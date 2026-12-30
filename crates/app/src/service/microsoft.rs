//! Microsoft Accounts (Outlook.com and Microsoft 365) on Microsoft Graph (docs/adr/0016 D7, D9,
//! owner decision 2026-11-19):
//!
//! - Sign-in: the Microsoft profile of `hyperbox-auth` (the `/common` authority, PKCE, a public
//!   client whose id comes from the configuration), in the browser with a loopback redirect.
//!   The address comes from the sign-in's `id_token`.
//! - The person then sees "Add this account?" (artboard SetupMicrosoft `done`): the sign-in waits
//!   in the service until "Add account" saves it or "Use another account" drops it. Nothing is
//!   saved before.
//! - The Account: the `microsoft` profile, `OAuth{Mail}` for mail and sending, both on Graph
//!   (no IMAP switch to turn on, and an admin's IMAP block does not stop it), the
//!   profile's semantics (a poll of 120 s), and its calendar on Graph with the same refresh token
//!   (`SameAsMail`). Accounts added before Hyperbox used Graph for mail stay on IMAP and SMTP.
//! - Sign in again: [`Service::reconnect`], as for Google.

use std::future::Future;

use hyperbox_auth::{Grant, OAuth};
use hyperbox_backends::{
    GRAPH_HOST, SHARED_MAILBOX_OWNER, SYNC_DAYS, SyncWindow, microsoft_profile,
    shared_mailbox_owner, signed_in_profile,
};
use hyperbox_core::contract::Error;
use hyperbox_core::contract::model::{
    Account, AccountId, CalendarBackend, CredentialRef, GrantId, MailBackend, ProfileId,
    ServiceConfig, SubmitBackend,
};
use hyperbox_core::contract::source::MailSource as _;

use super::Service;
use super::sign_in::{SignInError, lock, refused_log};

/// The copy of the steps that are not errors (artboard SetupMicrosoft `waiting`).
pub const MICROSOFT_BROWSER_TEXT: &str =
    "Microsoft’s sign-in page is open. Sign in there and you will come straight back here.";
pub const MICROSOFT_WAITING_TEXT: &str = "Waiting for Microsoft…";

/// A new Microsoft Account (id 0 until the store saves it): mail, sending and the calendar on
/// Graph, with the Microsoft sign-in, and the first sync window.
pub(crate) fn microsoft_account(address: String, name: String, tone: u8) -> Account {
    let profile = microsoft_profile(&address);
    let oauth = CredentialRef::OAuth {
        grant: GrantId::Mail,
    };
    let mut settings = serde_json::json!({});
    SyncWindow::Days(SYNC_DAYS).apply(&mut settings);
    Account {
        id: AccountId(0),
        address,
        name,
        tone,
        profile: ProfileId::Microsoft,
        identities: Vec::new(),
        mail: ServiceConfig::new(MailBackend::Graph, oauth.clone()),
        submit: ServiceConfig::new(SubmitBackend::Graph, oauth),
        calendar: Some(ServiceConfig::new(
            CalendarBackend::Graph,
            CredentialRef::SameAsMail,
        )),
        semantics: profile.semantics.clone(),
        settings,
    }
}

/// A Microsoft sign-in that ended in the browser, kept until the person adds the Account.
pub(super) struct SignedIn {
    oauth: OAuth,
    grant: Grant,
    address: String,
}

/// What "Add this account?" shows: the signed-in address and the host of each part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedInSummary {
    pub address: String,
    pub mail: String,
    pub sending: String,
}

impl Service {
    /// Signs in with Microsoft in the browser (`browser` gets the page once; the UI opens it)
    /// and keeps the sign-in until [`Service::add_microsoft_account`]. An address that is an
    /// Account already is refused. Cancel works as for [`Service::add_gmail_account`]. `hint`:
    /// the address Microsoft's page offers first.
    pub fn sign_in_with_microsoft(
        &self,
        hint: Option<String>,
        browser: impl FnOnce(&str) + Send,
    ) -> impl Future<Output = std::result::Result<SignedInSummary, SignInError>> + Send {
        let mut ticket = self.sign_in.begin();
        async move {
            self.keyring()?;
            let (oauth, grant, address) = ticket
                .guard(self.microsoft_sign_in(None, hint.as_deref(), false, browser))
                .await?;
            if self.account_with_address(&address).is_some() {
                return Err(SignInError::AlreadyAdded(address));
            }
            ticket.commit()?;
            let summary = SignedInSummary {
                address: address.clone(),
                mail: GRAPH_HOST.into(),
                sending: GRAPH_HOST.into(),
            };
            *lock(&self.sign_in.signed_in) = Some(SignedIn {
                oauth,
                grant,
                address,
            });
            Ok(summary)
        }
    }

    /// "Add account": saves the Account of the Microsoft sign-in that waits, with its refresh
    /// token in the keyring, and starts its loop. A save that fails takes the Account back.
    pub async fn add_microsoft_account(&self) -> std::result::Result<Account, SignInError> {
        let secrets = self.keyring()?;
        let SignedIn {
            oauth,
            grant,
            address,
        } = lock(&self.sign_in.signed_in).take().ok_or_else(|| {
            SignInError::Failed(Error::Invalid("Sign in with Microsoft first.".into()))
        })?;
        let _changing = self.account_changes.lock().await;
        if self.account_with_address(&address).is_some() {
            return Err(SignInError::AlreadyAdded(address));
        }
        // The `tid` of the sign-in says personal or work, whatever the address.
        let profile = signed_in_profile(&address, grant.personal());
        let (name, tone) = self.new_account_look(&address, profile.name);
        let account = microsoft_account(address, name, tone);
        self.add_signed_in(account, &secrets, oauth, grant).await
    }

    /// "Use another account", or Cancel, on "Add this account?": the sign-in is dropped and
    /// nothing is saved. `false` when no sign-in waited.
    pub fn discard_microsoft_sign_in(&self) -> bool {
        lock(&self.sign_in.signed_in).take().is_some()
    }

    /// Adds the shared mailbox `address`, opened with the Microsoft sign-in of the person of
    /// the Account `owner`. Mail only. Nothing stays saved when they cannot open it.
    pub fn add_shared_mailbox(
        &self,
        owner: AccountId,
        address: String,
        browser: impl FnOnce(&str) + Send,
    ) -> impl Future<Output = std::result::Result<Account, SignInError>> + Send {
        let mut ticket = self.sign_in.begin();
        async move {
            let secrets = self.keyring()?;
            let invalid = |m: &str| SignInError::Failed(Error::Invalid(m.into()));
            let address = address.trim().to_lowercase();
            if address.split('@').filter(|part| !part.is_empty()).count() != 2
                || address.contains(char::is_whitespace)
                || address.contains('/')
            {
                return Err(invalid("Enter the address of the shared mailbox."));
            }
            let owner = self
                .account(owner)
                .filter(|a| a.profile == ProfileId::Microsoft && shared_mailbox_owner(a).is_none())
                .ok_or_else(|| invalid("Choose a Microsoft work account."))?;
            if self.account_with_address(&address).is_some() {
                return Err(SignInError::AlreadyAdded(address));
            }
            let person = Some(owner.address.as_str());
            let (oauth, grant, _) = ticket
                .guard(self.microsoft_sign_in(person, person, true, browser))
                .await?;
            let _changing = self.account_changes.lock().await;
            if self.account_with_address(&address).is_some() {
                return Err(SignInError::AlreadyAdded(address));
            }
            ticket.commit()?;
            let name = address.split('@').next().unwrap_or_default().to_owned();
            let (_, tone) = self.new_account_look(&address, "Microsoft 365");
            let mut account = microsoft_account(address, name, tone);
            account.calendar = None;
            account.settings[SHARED_MAILBOX_OWNER] = owner.address.clone().into();
            let account = self.add_signed_in(account, &secrets, oauth, grant).await?;
            let opened = match self.backends.shared_mailbox(&account) {
                Ok(mail) => mail.folders().await.map(drop),
                Err(e) => Err(e),
            };
            if let Err(e) = opened {
                log::warn!(
                    "account {} cannot open its shared mailbox: {e}",
                    account.id.0
                );
                if self.take_back(account.id, &secrets).await {
                    self.accounts.send_modify(|map| {
                        map.remove(&account.id);
                    });
                }
                return Err(SignInError::Failed(Error::Invalid(format!(
                    "Cannot open that mailbox. Check the address and that you have full access to it. ({e})"
                ))));
            }
            Ok(account)
        }
    }

    /// Starts a Microsoft sign-in, gives its page to `browser`, and waits for the grant and its
    /// address. The caller's ticket bounds the wait. `hint`: the address the page offers first.
    pub(super) async fn microsoft_sign_in(
        &self,
        expected: Option<&str>,
        hint: Option<&str>,
        shared: bool,
        browser: impl FnOnce(&str) + Send,
    ) -> std::result::Result<(OAuth, Grant, String), SignInError> {
        let microsoft = self.backends.microsoft()?;
        let mut sign_in = if shared {
            microsoft.oauth.sign_in_for_shared_mailbox().await?
        } else {
            microsoft.oauth.sign_in().await?
        };
        if let Some(address) = hint {
            sign_in = sign_in.hint(address);
        }
        if let Some(address) = expected {
            sign_in = sign_in.expecting(address);
        }
        browser(sign_in.url());
        let grant = sign_in.finish().await.map_err(SignInError::from);
        if let Some(line) = grant
            .as_ref()
            .err()
            .and_then(|e| refused_log("Microsoft", e))
        {
            log::warn!("{line}");
        }
        let grant = grant?;
        let address = microsoft.oauth.verified_email(&grant).await?;
        Ok((microsoft.oauth, grant, address))
    }
}

#[cfg(test)]
mod tests;
