//! First start: a coordinator that finds no organization in its database
//! creates one by itself, so a packaged server works without a manual
//! `init`. It writes the organization key, the transport key and the
//! database, then issues a one-use invite for the first owner and keeps
//! it, as text, in [`SETUP_FILE`] in the state directory (owner-only).
//!
//! The domain comes from `org.domain`, or [`DEFAULT_DOMAIN`] when it is not
//! set. The invite registers devices under the user [`OWNER_NAME`], who
//! holds the owner role from the start.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use acequia_core::control::admin::{AdminCall, AdminError, AdminReply, Change, Role};
use acequia_core::{InviteCode, OrgDomain, StaticKeypair};

use crate::config::Settings;
use crate::keys::{KeyError, create_private_dir};
use crate::model::{Clock, InviteApproval, NameError, UserName};
use crate::store::Store;
use crate::{Coordinator, Error, InviteLinks, NewInvite, NewInviteTarget};

/// Domain of an organization created without `org.domain`. `.internal` is
/// reserved for private networks, so it never shadows a public name.
pub const DEFAULT_DOMAIN: &str = "acequia.internal";

/// File in the state directory holding the first owner's invite.
pub const SETUP_FILE: &str = "setup-link";

/// User the first owner's devices register under (rename it later).
pub const OWNER_NAME: &str = "owner";

/// The node command line that redeems the invite.
const NODE_CLI: &str = "acequia-cli";

/// Why the first start could not prepare the organization.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// Creating or opening the organization failed.
    #[error(transparent)]
    Coordinator(#[from] Error),
    /// A key file or the state directory could not be written.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The owner role could not be granted.
    #[error("cannot make `{OWNER_NAME}` an owner")]
    Role(#[source] AdminError),
    /// [`DEFAULT_DOMAIN`] or [`OWNER_NAME`] is rejected (a bug).
    #[error("invalid built-in name")]
    Name(#[source] NameError),
    /// The built-in domain does not parse (a bug).
    #[error("invalid built-in domain")]
    Domain(#[source] acequia_core::DnsNameError),
    /// No randomness for a new key.
    #[error("no randomness available")]
    Randomness(#[source] getrandom::Error),
    /// The setup file could not be written or read.
    #[error("cannot {op} {path}")]
    File {
        /// What was being done.
        op: &'static str,
        /// The file.
        path: PathBuf,
        /// OS error.
        #[source]
        source: io::Error,
    },
}

/// The first owner's invite, as written to [`SETUP_FILE`]. The text holds a
/// bearer secret: it is never logged, and `Debug` leaves it out.
pub struct OwnerSetup {
    /// Where the text was written.
    pub path: PathBuf,
    /// What `acequia-coordinator setup-link` prints.
    pub text: String,
}

impl std::fmt::Debug for OwnerSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerSetup")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Creates the organization when the database holds none: transport key,
/// organization key and database, then the first owner's invite
/// ([`issue_owner_invite`]). Returns `None` when an organization exists
/// (also when another replica created it first).
///
/// # Errors
///
/// [`SetupError`] when a key, the database or the setup file fails.
pub async fn initialize_if_empty<C: Clock + Clone>(
    store: &Store,
    settings: &Settings,
    clock: C,
) -> Result<Option<OwnerSetup>, SetupError> {
    match Coordinator::open(store.clone(), &settings.key_file, clock.clone()).await {
        Ok(_) => return Ok(None),
        Err(Error::NotInitialized) => {}
        Err(error) => return Err(error.into()),
    }
    let domain = match &settings.domain {
        Some(domain) => domain.clone(),
        None => OrgDomain::try_from(DEFAULT_DOMAIN).map_err(SetupError::Domain)?,
    };
    create_private_dir(&settings.state_dir)?;
    // A key file copied from another replica of the same organization stays.
    let key = StaticKeypair::generate().map_err(SetupError::Randomness)?;
    match settings.transport_key_file.create(&key) {
        Ok(()) | Err(KeyError::Exists { .. }) => {}
        Err(error) => return Err(error.into()),
    }
    let coordinator =
        match Coordinator::init(store.clone(), domain, &settings.key_file, clock).await {
            Ok(coordinator) => coordinator,
            Err(Error::AlreadyInitialized { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
    tracing::info!(
        domain = %coordinator.domain(),
        "no organization in the database: created one"
    );
    issue_owner_invite(&coordinator, settings).await.map(Some)
}

/// Issues a one-use invite registering devices as [`OWNER_NAME`], makes
/// that user an owner and writes the invite to [`SETUP_FILE`], replacing
/// an earlier one.
///
/// # Errors
///
/// [`SetupError`] when the invite, the role or the file fails.
pub async fn issue_owner_invite<C: Clock>(
    coordinator: &Coordinator<C>,
    settings: &Settings,
) -> Result<OwnerSetup, SetupError> {
    let name = UserName::try_from(OWNER_NAME).map_err(SetupError::Name)?;
    // A member, not a placeholder: placeholders hold no roles.
    let owner = match coordinator.user(OWNER_NAME).await {
        Ok(user) => user,
        Err(Error::UnknownUser(_)) => coordinator.create_user(name, false, None).await?,
        Err(error) => return Err(error.into()),
    };
    if !is_owner(coordinator, owner.id).await? {
        coordinator
            .apply_as_operator(Change::RoleSet {
                user: owner.id,
                role: Role::Owner,
                member: true,
            })
            .await
            .map_err(SetupError::Role)?;
    }
    let (invite, code) = coordinator
        .create_invite(NewInvite {
            target: NewInviteTarget::User(owner.id),
            max_uses: Some(1),
            ttl: settings.invite.ttl,
            groups: Vec::new(),
            approval: InviteApproval::None,
        })
        .await?;
    let key = settings.transport_key_file.load()?;
    let text = setup_text(
        coordinator,
        settings,
        &key,
        &code,
        &invite.expires_at.to_string(),
    );
    let path = settings.state_dir.join(SETUP_FILE);
    write_private(&path, &text)?;
    tracing::info!(
        file = %path.display(),
        expires = %invite.expires_at,
        "first owner invite written; `acequia-coordinator setup-link` prints it"
    );
    Ok(OwnerSetup { path, text })
}

async fn is_owner<C: Clock>(
    coordinator: &Coordinator<C>,
    user: acequia_core::UserId,
) -> Result<bool, SetupError> {
    match coordinator
        .operator_view(AdminCall::Roles)
        .await
        .map_err(SetupError::Role)?
    {
        AdminReply::Roles(members) => Ok(members
            .iter()
            .any(|member| member.user == user && member.role == Role::Owner)),
        _ => Err(SetupError::Role(AdminError::Internal)),
    }
}

/// Reads [`SETUP_FILE`] from the state directory.
///
/// # Errors
///
/// [`SetupError::File`] when it is missing or unreadable.
pub fn read_setup(settings: &Settings) -> Result<String, SetupError> {
    let path = settings.state_dir.join(SETUP_FILE);
    fs::read_to_string(&path).map_err(|source| SetupError::File {
        op: "read",
        path,
        source,
    })
}

fn setup_text<C: Clock>(
    coordinator: &Coordinator<C>,
    settings: &Settings,
    key: &StaticKeypair,
    code: &InviteCode,
    expires: &str,
) -> String {
    let coordinator_key = key.coordinator_key();
    let links = &settings.invite_links;
    let link = (!links.endpoints.is_empty())
        .then(|| InviteLinks {
            name: links.name.clone(),
            endpoints: links.endpoints.clone(),
            coordinator_key,
            web_host: links.web_host.clone(),
        })
        .and_then(|links| {
            let link = coordinator.invite_link_with(&links, code)?;
            let web = links.web_host.as_ref().map(|host| link.web_uri(host));
            Some((link, web))
        });
    let domain = coordinator.domain();
    let how = if let Some((link, web)) = link {
        let web = web.map_or_else(String::new, |web| format!("\nOr open {web}\n"));
        format!(
            "Join from the acequia app, or on a server:\n\n    {NODE_CLI} login '{link}'\n{web}"
        )
    } else {
        format!(
            "Set invite.endpoints in the coordinator configuration to get a link. \
             Until then, on the device:\n\n    {NODE_CLI} login {code} \
             --coordinator <this server>:{port} --coordinator-key {coordinator_key}\n",
            port = settings.serve.listen.port()
        )
    };
    format!(
        "acequia organization {domain}: invite for the first owner (one device, expires {expires}).\n\n\
         {how}\nInvite code: {code}\nCoordinator key: {coordinator_key}\n"
    )
}

/// Writes `text` to `path`, readable by the owner only, replacing it.
fn write_private(path: &Path, text: &str) -> Result<(), SetupError> {
    let io = |op, source| SetupError::File {
        op,
        path: path.to_owned(),
        source,
    };
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io("replace", error)),
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| io("create", error))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| io("write", error))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::config::{Config, Paths, Settings};
    use crate::model::SystemClock;
    use crate::store::Store;
    use crate::{Coordinator, Error};

    use super::{OWNER_NAME, SETUP_FILE, initialize_if_empty, issue_owner_invite, read_setup};

    fn settings(root: &Path) -> Settings {
        Config::default()
            .resolve(&Paths {
                config_dir: root.join("config"),
                state_dir: root.join("state"),
            })
            .unwrap()
    }

    async fn store(settings: &Settings) -> Store {
        std::fs::create_dir_all(&settings.state_dir).unwrap();
        let store = Store::connect(&settings.database_url, 2).await.unwrap();
        store.migrate().await.unwrap();
        store
    }

    #[tokio::test]
    async fn first_start_creates_the_organization_and_an_owner_invite() {
        let root = tempfile::tempdir().unwrap();
        let settings = settings(root.path());
        let store = store(&settings).await;

        let setup = initialize_if_empty(&store, &settings, SystemClock)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(setup.path, settings.state_dir.join(SETUP_FILE));
        assert!(setup.text.contains("acequia.internal"), "{}", setup.text);
        assert!(
            setup.text.contains("acequia-cli login aq-"),
            "{}",
            setup.text
        );
        assert_eq!(read_setup(&settings).unwrap(), setup.text);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&setup.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        settings.transport_key_file.load().unwrap();

        let coordinator = Coordinator::open(store.clone(), &settings.key_file, SystemClock)
            .await
            .unwrap();
        assert_eq!(coordinator.domain().as_str(), "acequia.internal");
        let owner = coordinator.user(OWNER_NAME).await.unwrap();
        assert!(super::is_owner(&coordinator, owner.id).await.unwrap());
        let invites = coordinator.invites().await.unwrap();
        assert_eq!(invites.len(), 1);
        assert_eq!(invites[0].max_uses, Some(1));

        // Later starts change nothing.
        assert!(
            initialize_if_empty(&store, &settings, SystemClock)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(coordinator.invites().await.unwrap().len(), 1);
        assert_eq!(read_setup(&settings).unwrap(), setup.text);

        // A new owner invite targets the same user and replaces the file.
        let renewed = issue_owner_invite(&coordinator, &settings).await.unwrap();
        assert_ne!(renewed.text, setup.text);
        assert_eq!(read_setup(&settings).unwrap(), renewed.text);
        assert_eq!(coordinator.users().await.unwrap().len(), 1);
        assert_eq!(coordinator.invites().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn the_configured_domain_and_endpoints_are_used() {
        let root = tempfile::tempdir().unwrap();
        let mut settings = settings(root.path());
        settings.domain = Some("corp.example".try_into().unwrap());
        settings.invite_links.endpoints = vec!["vpn.corp.example:7447".parse().unwrap()];
        let store = store(&settings).await;

        let setup = initialize_if_empty(&store, &settings, SystemClock)
            .await
            .unwrap()
            .unwrap();
        assert!(setup.text.contains("corp.example"), "{}", setup.text);
        assert!(
            setup.text.contains("acequia-cli login 'acequia://"),
            "{}",
            setup.text
        );
    }

    #[tokio::test]
    async fn an_existing_organization_is_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let settings = settings(root.path());
        let store = store(&settings).await;
        Coordinator::init(
            store.clone(),
            "acme.example".try_into().unwrap(),
            &settings.key_file,
            SystemClock,
        )
        .await
        .unwrap();

        assert!(
            initialize_if_empty(&store, &settings, SystemClock)
                .await
                .unwrap()
                .is_none()
        );
        assert!(read_setup(&settings).is_err());
        assert!(matches!(
            Coordinator::init(
                store,
                "acme.example".try_into().unwrap(),
                &settings.key_file,
                SystemClock
            )
            .await,
            Err(Error::AlreadyInitialized { .. } | Error::Key(_))
        ));
    }
}
