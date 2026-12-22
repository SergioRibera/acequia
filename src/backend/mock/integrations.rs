//! API tokens and webhooks of the mock (page 10 of the Penpot file): the
//! boards' tokens and webhooks, the owners' approval rule and the
//! delivery log.

use std::collections::BTreeSet;

use super::{MockWorld, World};
use crate::backend::BackendError;
use crate::backend::types::{
    AdminRoles, Ago, Created, DelegableRole, Delivery, DeliveryError, DeliveryState,
    EventSelection, EventType, Field, FieldError, IntegrationsSummary, NewToken, NewWebhook,
    Paused, PendingToken, RequestId, Role, Scope, Secret, Submitted, Token, TokenCall, TokenId,
    TokenLifetime, TokenState, TokenUse, Tokens, Webhook, WebhookContent, WebhookId, role_scopes,
};

/// The viewer of the boards.
const ME: &str = "sergio";
/// Seconds in a day.
const DAY: i64 = 86_400;
/// Live tokens an organization holds at most.
const TOKENS_MAX: usize = 50;
/// Webhooks an organization holds at most.
const WEBHOOKS_MAX: usize = 20;

/// Integrations of the mock organization.
#[derive(Debug)]
pub(super) struct Integrations {
    /// Owners: with two or more, creations wait for another one.
    pub(super) owners: u32,
    tokens: Vec<Token>,
    calls: Vec<(TokenId, TokenCall)>,
    pending: Vec<(PendingToken, NewToken)>,
    webhooks: Vec<Webhook>,
    deliveries: Vec<(WebhookId, Delivery)>,
    /// Tokens people admins created (they end when owners turn that off).
    by_people_admins: Vec<TokenId>,
    /// The next test answers this (status, milliseconds), or an error.
    test_answer: Result<(u16, u32), DeliveryError>,
    next: u32,
}

fn token(id: u32, name: &str, role: Role, scopes: &[Scope], by: &str) -> Token {
    Token {
        id: TokenId(id),
        name: name.into(),
        role,
        scopes: scopes.to_vec(),
        networks: Vec::new(),
        lifetime: TokenLifetime::Days90,
        created_by: by.into(),
        mine: by == ME,
        created: Ago(20 * DAY.unsigned_abs()),
        state: TokenState::Active,
        expires_in: Some(60 * DAY),
        claim_left: None,
        approved_by: None,
        last_used: None,
        revoked_by: None,
        revoked: None,
        reason: String::new(),
    }
}

const fn past(token: &Token) -> bool {
    matches!(token.state, TokenState::Expired | TokenState::Revoked)
}

fn call(at: u64, method: &str, route: &str, status: u16, error: Option<&str>) -> TokenCall {
    TokenCall {
        request: format!("{at}-{route}"),
        time: 1_900_000_000 - i64::try_from(at).unwrap_or(0),
        at: Ago(at),
        method: method.into(),
        route: route.into(),
        status,
        error: error.map(str::to_owned),
        from: "203.0.113.10".into(),
    }
}

fn delivery(n: u32, event: EventType, state: DeliveryState, status: Option<u16>) -> Delivery {
    Delivery {
        id: format!("msg_2x7c{n:04}q8r3vmkd5h0tnw6j4f"),
        event: format!("evt_7vgr{n:04}joqzjwxh5prx2b6h"),
        event_type: event,
        attempt: match state {
            DeliveryState::Retrying => 3,
            DeliveryState::Failed => 8,
            DeliveryState::Pending => 0,
            DeliveryState::Succeeded | DeliveryState::Dropped => 1,
        },
        state,
        next_in: (state == DeliveryState::Retrying).then_some(1_500),
        status,
        duration_ms: status.map(|_| 140),
        error: if status.is_none() && state != DeliveryState::Pending {
            Some(DeliveryError::Timeout)
        } else {
            None
        },
        excerpt: match status {
            Some(503) => "upstream unavailable".into(),
            Some(200) => "{\"ok\":true}".into(),
            _ => String::new(),
        },
        time: 1_900_000_000 - i64::from(n) * 600,
        at: Ago(u64::from(n) * 600),
    }
}

impl Integrations {
    /// The boards' tokens and webhooks; `owners` decides approvals.
    pub(super) fn seed(owners: u32) -> Self {
        let backup = Token {
            lifetime: TokenLifetime::Never,
            expires_in: None,
            last_used: Some(TokenUse {
                ago: Ago(7 * 3_600),
                from: "203.0.113.10".into(),
            }),
            ..token(
                1,
                "backup-nocturno",
                Role::Auditor,
                &[Scope::RulesRead, Scope::DevicesRead, Scope::AuditRead],
                ME,
            )
        };
        let rrhh = Token {
            expires_in: Some(6 * DAY),
            approved_by: Some("sergio".into()),
            last_used: Some(TokenUse {
                ago: Ago(2 * 3_600),
                from: "198.51.100.7".into(),
            }),
            ..token(
                2,
                "rrhh-onboarding",
                Role::PeopleAdmin,
                &[Scope::InvitesCreate, Scope::InvitesRead, Scope::UsersRead],
                "marta",
            )
        };
        let terraform = Token {
            expires_in: Some(61 * DAY),
            last_used: Some(TokenUse {
                ago: Ago(1_800),
                from: "203.0.113.24".into(),
            }),
            ..token(
                3,
                "terraform-red",
                Role::NetworkAdmin,
                &[Scope::RulesRead, Scope::RulesWrite, Scope::DnsWrite],
                ME,
            )
        };
        let expired = Token {
            state: TokenState::Expired,
            expires_in: Some(-12 * DAY),
            lifetime: TokenLifetime::Days30,
            ..token(4, "ci-antiguo", Role::Auditor, &[Scope::RulesRead], ME)
        };
        let revoked = Token {
            state: TokenState::Revoked,
            revoked_by: Some("marta".into()),
            revoked: Some(Ago(3 * DAY.unsigned_abs())),
            reason: "Ya no se usa".into(),
            ..token(
                5,
                "lector-viejo",
                Role::Auditor,
                &[Scope::UsersRead],
                "marta",
            )
        };
        let calls = vec![
            (
                TokenId(2),
                call(7_200, "POST", "/api/v1/invites", 201, None),
            ),
            (TokenId(2), call(7_300, "GET", "/api/v1/users", 200, None)),
            (
                TokenId(2),
                call(9_000, "POST", "/api/v1/invites", 403, Some("scope_missing")),
            ),
            (
                TokenId(3),
                call(1_800, "POST", "/api/v1/changes", 202, None),
            ),
            (TokenId(1), call(25_200, "GET", "/api/v1/rules", 200, None)),
            (
                TokenId(5),
                call(3_600, "GET", "/api/v1/users", 401, Some("token_revoked")),
            ),
            (
                TokenId(4),
                call(600, "GET", "/api/v1/rules", 401, Some("token_expired")),
            ),
        ];
        let webhook = |id: u32, name: &str, url: &str| Webhook {
            id: WebhookId(id),
            name: name.into(),
            url: url.into(),
            events: EventSelection::All,
            content: WebhookContent::Identifiers,
            paused: None,
            secret_age: Ago(40 * DAY.unsigned_abs()),
            secret_claim_left: None,
            created_by: ME.into(),
            mine: true,
            last_success: Some(Ago(300)),
            failing_since: None,
            queued: 0,
            dropped: 0,
            succeeded_24h: 48,
            failed_24h: 0,
        };
        let alertas = Webhook {
            events: EventSelection::Only(BTreeSet::from([
                EventType::ExitDown,
                EventType::ExitUp,
                EventType::PostureFailing,
                EventType::RequestCreated,
            ])),
            failing_since: Some(Ago(2 * 3_600)),
            last_success: Some(Ago(2 * 3_600 + 600)),
            queued: 12,
            succeeded_24h: 20,
            failed_24h: 31,
            ..webhook(1, "alertas-ops", "https://ops.acme.example/hooks/acequia")
        };
        let rrhh_hook = Webhook {
            events: EventSelection::Only(BTreeSet::from([
                EventType::InviteUsed,
                EventType::DevicePendingApproval,
                EventType::UserCreated,
            ])),
            content: WebhookContent::Full,
            ..webhook(
                2,
                "rrhh-plataforma",
                "https://rrhh.acme.example/webhooks/red",
            )
        };
        let siem = Webhook {
            paused: Some(Paused::Manual),
            succeeded_24h: 0,
            ..webhook(3, "siem", "https://siem.acme.example/ingest/acequia")
        };
        let deliveries = vec![
            (
                WebhookId(1),
                delivery(1, EventType::ExitDown, DeliveryState::Retrying, Some(503)),
            ),
            (
                WebhookId(1),
                delivery(2, EventType::RequestCreated, DeliveryState::Retrying, None),
            ),
            (
                WebhookId(1),
                delivery(
                    3,
                    EventType::PostureFailing,
                    DeliveryState::Failed,
                    Some(503),
                ),
            ),
            (
                WebhookId(1),
                delivery(4, EventType::ExitUp, DeliveryState::Succeeded, Some(200)),
            ),
            (
                WebhookId(2),
                delivery(
                    5,
                    EventType::InviteUsed,
                    DeliveryState::Succeeded,
                    Some(200),
                ),
            ),
        ];
        let metricas = NewToken {
            name: "metricas-red".into(),
            role: Role::NetworkAdmin,
            scopes: vec![Scope::RulesRead, Scope::DevicesRead],
            networks: Vec::new(),
            lifetime: TokenLifetime::Days90,
            acknowledge_no_expiry: false,
        };
        let pending = if owners > 1 {
            vec![(
                PendingToken {
                    request: RequestId(9_001),
                    name: metricas.name.clone(),
                    role: metricas.role,
                    scopes: metricas.scopes.len(),
                    author: ME.into(),
                    mine: true,
                },
                metricas,
            )]
        } else {
            Vec::new()
        };
        Self {
            owners,
            tokens: vec![backup, rrhh, terraform, expired, revoked],
            calls,
            pending,
            webhooks: vec![alertas, rrhh_hook, siem],
            deliveries,
            by_people_admins: Vec::new(),
            test_answer: Ok((200, 140)),
            next: 100,
        }
    }

    const fn fresh(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    fn live_tokens(&self) -> usize {
        self.tokens
            .iter()
            .filter(|t| matches!(t.state, TokenState::Active | TokenState::Unclaimed))
            .count()
            + self.pending.len()
    }
}

/// What the viewer may do with integrations.
#[derive(Clone, Copy, Debug)]
struct Reach {
    roles: AdminRoles,
    /// "Admin de personas crea tokens".
    people_tokens: bool,
}

impl Reach {
    const fn owner(self) -> bool {
        self.roles.owner
    }
    /// A people admin allowed to create tokens of their role.
    const fn people_creator(self) -> bool {
        !self.roles.owner && self.roles.people && self.people_tokens
    }
    const fn reads_tokens(self) -> bool {
        self.roles.owner || self.roles.network || self.roles.auditor || self.people_creator()
    }
    const fn reads_webhooks(self) -> bool {
        self.roles.owner || self.roles.network || self.roles.auditor
    }
    fn sees(self, token: &Token) -> bool {
        self.roles.owner
            || self.roles.network
            || self.roles.auditor
            || (self.people_creator() && token.mine && token.role == Role::PeopleAdmin)
    }
}

impl World {
    fn reach(&self) -> Reach {
        Reach {
            roles: self.status.admin.unwrap_or_default(),
            people_tokens: self.settings.people_admins_create_tokens,
        }
    }

    /// Owners need another owner's approval; people admins need the other
    /// people admin's when there are two (the boards' organization has one).
    fn needs_approval(&self) -> bool {
        self.reach().owner() && self.integrations.owners > 1
    }

    pub(super) fn integrations_summary(&self) -> IntegrationsSummary {
        let reach = self.reach();
        let tokens: Vec<&Token> = self
            .integrations
            .tokens
            .iter()
            .filter(|t| reach.sees(t))
            .collect();
        let webhooks = if reach.reads_webhooks() {
            self.integrations.webhooks.as_slice()
        } else {
            &[]
        };
        IntegrationsSummary {
            tokens_active: count(tokens.iter().filter(|t| t.state == TokenState::Active)),
            tokens_mine: count(
                tokens
                    .iter()
                    .filter(|t| t.mine && t.state == TokenState::Active),
            ),
            tokens_to_claim: count(
                tokens
                    .iter()
                    .filter(|t| t.mine && t.state == TokenState::Unclaimed),
            ),
            webhooks: count(webhooks.iter()),
            webhooks_failing: webhooks
                .iter()
                .filter(|w| w.failing_since.is_some() || w.paused == Some(Paused::Failing))
                .map(|w| w.name.clone())
                .collect(),
            people_admins_create_tokens: self.settings.people_admins_create_tokens,
        }
    }

    pub(super) fn tokens_list(&self) -> Result<Tokens, BackendError> {
        let reach = self.reach();
        if !reach.reads_tokens() {
            return Err(BackendError::Denied);
        }
        Ok(Tokens {
            tokens: self
                .integrations
                .tokens
                .iter()
                .filter(|t| reach.sees(t) && !past(t))
                .cloned()
                .collect(),
            pending: self
                .integrations
                .pending
                .iter()
                .filter(|(p, _)| reach.owner() || p.mine)
                .map(|(p, _)| p.clone())
                .collect(),
        })
    }

    pub(super) fn token_of(&self, id: TokenId) -> Result<Token, BackendError> {
        let reach = self.reach();
        self.integrations
            .tokens
            .iter()
            .find(|t| t.id == id && reach.sees(t))
            .cloned()
            .ok_or_else(gone)
    }

    /// Expired and revoked tokens the viewer may see.
    pub(super) fn past_tokens_list(&self) -> Result<Vec<Token>, BackendError> {
        let reach = self.reach();
        if !reach.reads_tokens() {
            return Err(BackendError::Denied);
        }
        Ok(self
            .integrations
            .tokens
            .iter()
            .filter(|t| reach.sees(t) && past(t))
            .cloned()
            .collect())
    }

    pub(super) fn token_calls(&self, id: TokenId) -> Result<Vec<TokenCall>, BackendError> {
        self.token_of(id)?;
        Ok(self
            .integrations
            .calls
            .iter()
            .filter(|(t, _)| *t == id)
            .map(|(_, c)| c.clone())
            .collect())
    }

    pub(super) fn delegable(&self) -> Result<Vec<DelegableRole>, BackendError> {
        let reach = self.reach();
        let roles: &[Role] = if reach.owner() {
            &[Role::NetworkAdmin, Role::PeopleAdmin, Role::Auditor]
        } else if reach.people_creator() {
            &[Role::PeopleAdmin]
        } else {
            return Err(BackendError::Denied);
        };
        Ok(roles
            .iter()
            .map(|role| DelegableRole {
                role: *role,
                scopes: role_scopes(*role),
            })
            .collect())
    }

    pub(super) fn new_token(&mut self, spec: NewToken) -> Result<Created<Token>, BackendError> {
        let delegable = self.delegable()?;
        let mut errors = Vec::new();
        let name_ok = !spec.name.is_empty()
            && spec.name.len() <= 64
            && spec
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !name_ok {
            errors.push(FieldError {
                field: Field::Name,
                message: "Usá de 1 a 64 letras minúsculas, números o guiones.".into(),
            });
        } else if self.integrations.tokens.iter().any(|t| t.name == spec.name)
            || self
                .integrations
                .pending
                .iter()
                .any(|(p, _)| p.name == spec.name)
        {
            errors.push(FieldError {
                field: Field::Name,
                message: "Ya hay un token con ese nombre.".into(),
            });
        }
        let Some(allowed) = delegable.iter().find(|d| d.role == spec.role) else {
            return Err(BackendError::Denied);
        };
        if spec.scopes.is_empty() {
            errors.push(FieldError {
                field: Field::Scopes,
                message: "Elegí al menos un permiso.".into(),
            });
        } else if spec.scopes.iter().any(|s| !allowed.scopes.contains(s)) {
            errors.push(FieldError {
                field: Field::Scopes,
                message: "Hay permisos que no son del rol elegido.".into(),
            });
        }
        if let Some(bad) = spec
            .networks
            .iter()
            .find(|n| n.parse::<acequia_core::IpNetwork>().is_err())
        {
            errors.push(FieldError {
                field: Field::Networks,
                message: format!("{bad} no es una red válida, por ejemplo 203.0.113.0/24."),
            });
        }
        if spec.lifetime == TokenLifetime::Never && !spec.acknowledge_no_expiry {
            errors.push(FieldError {
                field: Field::Name,
                message: "Confirmá que el token no vence.".into(),
            });
        }
        if !errors.is_empty() {
            return Err(BackendError::Invalid(errors));
        }
        if self.integrations.live_tokens() >= TOKENS_MAX {
            return Err(BackendError::Refused(
                "La organización ya tiene 50 tokens. Revocá alguno primero.".into(),
            ));
        }
        if self.needs_approval() {
            let request = RequestId(self.integrations.fresh());
            self.integrations.pending.push((
                PendingToken {
                    request,
                    name: spec.name.clone(),
                    role: spec.role,
                    scopes: spec.scopes.len(),
                    author: ME.into(),
                    mine: true,
                },
                spec,
            ));
            return Ok(Created::Requested { request });
        }
        let id = TokenId(self.integrations.fresh());
        let item = Token {
            networks: spec.networks.clone(),
            lifetime: spec.lifetime,
            created: Ago(0),
            expires_in: spec.lifetime.days().map(|d| i64::from(d) * DAY),
            ..token(id.0, &spec.name, spec.role, &spec.scopes, ME)
        };
        self.integrations.tokens.insert(0, item.clone());
        if self.reach().people_creator() {
            self.integrations.by_people_admins.push(id);
        }
        Ok(Created::Shown {
            item: Box::new(item),
            secret: Secret::new(format!("aqt_{}", fake_secret(id.0, 64))),
        })
    }

    pub(super) fn claim(&mut self, id: TokenId) -> Result<Secret, BackendError> {
        let token = self
            .integrations
            .tokens
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(gone)?;
        if !token.mine || token.state != TokenState::Unclaimed {
            return Err(BackendError::Refused(
                "Solo quien pidió el token puede verlo, una vez.".into(),
            ));
        }
        token.state = TokenState::Active;
        token.claim_left = None;
        token.expires_in = token.lifetime.days().map(|d| i64::from(d) * DAY);
        Ok(Secret::new(format!("aqt_{}", fake_secret(id.0, 64))))
    }

    pub(super) fn revoke(&mut self, id: TokenId, reason: String) -> Result<(), BackendError> {
        let reach = self.reach();
        let token = self
            .integrations
            .tokens
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(gone)?;
        if !(reach.owner() || (reach.people_creator() && token.mine)) {
            return Err(BackendError::Denied);
        }
        token.state = TokenState::Revoked;
        token.revoked_by = Some(ME.into());
        token.revoked = Some(Ago(0));
        token.reason = reason;
        Ok(())
    }

    /// Turning "Admin de personas crea tokens" off ends their tokens.
    pub(super) fn end_people_admin_tokens(&mut self) {
        let made = self.integrations.by_people_admins.clone();
        for token in &mut self.integrations.tokens {
            if made.contains(&token.id) && token.state == TokenState::Active {
                token.state = TokenState::Revoked;
                token.revoked = Some(Ago(0));
            }
        }
    }

    pub(super) fn webhooks_list(&self) -> Result<Vec<Webhook>, BackendError> {
        if !self.reach().reads_webhooks() {
            return Err(BackendError::Denied);
        }
        Ok(self.integrations.webhooks.clone())
    }

    pub(super) fn webhook_of(&self, id: WebhookId) -> Result<Webhook, BackendError> {
        self.webhooks_list()?
            .into_iter()
            .find(|w| w.id == id)
            .ok_or_else(gone)
    }

    pub(super) fn deliveries_of(
        &self,
        id: WebhookId,
        state: Option<DeliveryState>,
    ) -> Result<Vec<Delivery>, BackendError> {
        self.webhook_of(id)?;
        Ok(self
            .integrations
            .deliveries
            .iter()
            .filter(|(w, d)| *w == id && state.is_none_or(|s| d.state == s))
            .map(|(_, d)| d.clone())
            .collect())
    }

    pub(super) fn delivery_of(
        &self,
        webhook: WebhookId,
        id: &str,
    ) -> Result<Delivery, BackendError> {
        self.deliveries_of(webhook, None)?
            .into_iter()
            .find(|d| d.id == id)
            .ok_or_else(gone)
    }

    fn require_owner(&self) -> Result<(), BackendError> {
        if self.reach().owner() {
            Ok(())
        } else {
            Err(BackendError::Denied)
        }
    }

    fn check_webhook(&self, spec: &NewWebhook, except: Option<WebhookId>) -> Vec<FieldError> {
        let mut errors = Vec::new();
        let others = self
            .integrations
            .webhooks
            .iter()
            .filter(|w| Some(w.id) != except);
        let name_ok = !spec.name.is_empty()
            && spec.name.len() <= 64
            && spec
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !name_ok {
            errors.push(FieldError {
                field: Field::Name,
                message: "Usá de 1 a 64 letras minúsculas, números o guiones.".into(),
            });
        } else if others.clone().any(|w| w.name == spec.name) {
            errors.push(FieldError {
                field: Field::Name,
                message: "Ya hay un webhook con ese nombre.".into(),
            });
        }
        if let Some(problem) = url_problem(&spec.url) {
            errors.push(FieldError {
                field: Field::Url,
                message: problem.into(),
            });
        } else if others.clone().any(|w| w.url == spec.url) {
            errors.push(FieldError {
                field: Field::Url,
                message: "Otro webhook ya usa esa URL.".into(),
            });
        }
        if spec.events.is_empty() {
            errors.push(FieldError {
                field: Field::Events,
                message: "Elegí al menos un evento.".into(),
            });
        }
        errors
    }

    pub(super) fn new_webhook(
        &mut self,
        spec: NewWebhook,
    ) -> Result<Created<Webhook>, BackendError> {
        self.require_owner()?;
        let errors = self.check_webhook(&spec, None);
        if !errors.is_empty() {
            return Err(BackendError::Invalid(errors));
        }
        if self.integrations.webhooks.len() >= WEBHOOKS_MAX {
            return Err(BackendError::Refused(
                "La organización ya tiene 20 webhooks.".into(),
            ));
        }
        if self.needs_approval() {
            return Ok(Created::Requested {
                request: RequestId(self.integrations.fresh()),
            });
        }
        let id = WebhookId(self.integrations.fresh());
        let item = Webhook {
            id,
            name: spec.name,
            url: spec.url,
            events: spec.events,
            content: spec.content,
            paused: (!spec.enabled).then_some(Paused::Manual),
            secret_age: Ago(0),
            secret_claim_left: None,
            created_by: ME.into(),
            mine: true,
            last_success: None,
            failing_since: None,
            queued: 0,
            dropped: 0,
            succeeded_24h: 0,
            failed_24h: 0,
        };
        self.integrations.webhooks.push(item.clone());
        Ok(Created::Shown {
            item: Box::new(item),
            secret: Secret::new(format!("whsec_{}", fake_secret(id.0, 43))),
        })
    }

    pub(super) fn edit_webhook(
        &mut self,
        id: WebhookId,
        spec: NewWebhook,
    ) -> Result<Submitted, BackendError> {
        self.require_owner()?;
        let errors = self.check_webhook(&spec, Some(id));
        if !errors.is_empty() {
            return Err(BackendError::Invalid(errors));
        }
        if self.needs_approval() {
            return Ok(Submitted::Requested {
                id: RequestId(self.integrations.fresh()),
                approver: "marta".into(),
            });
        }
        let webhook = self.webhook_mut(id)?;
        webhook.name = spec.name;
        webhook.url = spec.url;
        webhook.events = spec.events;
        webhook.content = spec.content;
        self.version += 1;
        Ok(Submitted::Applied {
            version: self.version,
        })
    }

    fn webhook_mut(&mut self, id: WebhookId) -> Result<&mut Webhook, BackendError> {
        self.integrations
            .webhooks
            .iter_mut()
            .find(|w| w.id == id)
            .ok_or_else(gone)
    }

    pub(super) fn webhook_enabled(&mut self, id: WebhookId, on: bool) -> Result<(), BackendError> {
        self.require_owner()?;
        let webhook = self.webhook_mut(id)?;
        webhook.paused = (!on).then_some(Paused::Manual);
        Ok(())
    }

    pub(super) fn webhook_rotate(&mut self, id: WebhookId) -> Result<Secret, BackendError> {
        self.require_owner()?;
        self.webhook_mut(id)?.secret_age = Ago(0);
        Ok(Secret::new(format!("whsec_{}", fake_secret(id.0 + 7, 43))))
    }

    pub(super) fn webhook_claim(&mut self, id: WebhookId) -> Result<Secret, BackendError> {
        let webhook = self.webhook_mut(id)?;
        if !webhook.mine || webhook.secret_claim_left.is_none() {
            return Err(BackendError::Refused("El secreto ya se mostró.".into()));
        }
        webhook.secret_claim_left = None;
        Ok(Secret::new(format!("whsec_{}", fake_secret(id.0, 43))))
    }

    pub(super) fn webhook_delete(&mut self, id: WebhookId) -> Result<(), BackendError> {
        self.require_owner()?;
        self.integrations.webhooks.retain(|w| w.id != id);
        self.integrations.deliveries.retain(|(w, _)| *w != id);
        Ok(())
    }

    pub(super) fn webhook_test(&mut self, id: WebhookId) -> Result<Delivery, BackendError> {
        self.require_owner()?;
        self.webhook_mut(id)?;
        let n = self.integrations.fresh();
        let mut test = delivery(n, EventType::WebhookTest, DeliveryState::Succeeded, None);
        test.at = Ago(0);
        test.attempt = 1;
        match self.integrations.test_answer {
            Ok((status, ms)) => {
                test.status = Some(status);
                test.duration_ms = Some(ms);
                test.error = None;
                test.excerpt = "{\"ok\":true}".into();
                if !(200..300).contains(&status) {
                    test.state = DeliveryState::Failed;
                }
            }
            Err(error) => {
                test.state = DeliveryState::Failed;
                test.status = None;
                test.duration_ms = None;
                test.error = Some(error);
                test.excerpt = String::new();
            }
        }
        self.integrations.deliveries.insert(0, (id, test.clone()));
        Ok(test)
    }

    pub(super) fn delivery_retry(
        &mut self,
        webhook: WebhookId,
        id: &str,
    ) -> Result<Delivery, BackendError> {
        self.require_owner()?;
        let entry = self
            .integrations
            .deliveries
            .iter_mut()
            .find(|(w, d)| *w == webhook && d.id == id)
            .ok_or_else(gone)?;
        let d = &mut entry.1;
        d.attempt = d.attempt.saturating_add(1).min(8);
        d.state = DeliveryState::Succeeded;
        d.status = Some(200);
        d.duration_ms = Some(120);
        d.error = None;
        d.next_in = None;
        d.excerpt = "{\"ok\":true}".into();
        Ok(d.clone())
    }

    pub(super) fn webhook_resume(&mut self, id: WebhookId) -> Result<u32, BackendError> {
        self.require_owner()?;
        let webhook = self.webhook_mut(id)?;
        let requeued = webhook.queued;
        webhook.paused = None;
        webhook.failing_since = None;
        Ok(requeued)
    }
}

fn gone() -> BackendError {
    BackendError::Refused("Ya no existe.".into())
}

fn count<T>(items: impl Iterator<Item = T>) -> u32 {
    u32::try_from(items.count()).unwrap_or(u32::MAX)
}

/// Deterministic base32-looking text for secrets of the mock.
fn fake_secret(seed: u32, len: usize) -> String {
    const DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut state = u64::from(seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            char::from(DIGITS[usize::try_from(state % 32).unwrap_or(0)])
        })
        .collect()
}

/// Why a webhook URL is refused before asking the coordinator (W13; the
/// coordinator decides, with the addresses names resolve to).
fn url_problem(url: &str) -> Option<&'static str> {
    let url = url.trim();
    if url.is_empty() {
        return Some("Escribí la URL que recibe los eventos.");
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Some("La URL empieza con https://.");
    };
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    if url.contains('#') {
        return Some("La URL no puede tener fragmento (#).");
    }
    if host_port.contains('@') {
        return Some("La URL no puede llevar usuario ni contraseña.");
    }
    let host = host_port
        .strip_prefix('[')
        .and_then(|h| h.split(']').next())
        .unwrap_or_else(|| host_port.rsplit_once(':').map_or(host_port, |(h, _)| h))
        .to_ascii_lowercase();
    if host.is_empty() {
        return Some("Falta el nombre del servidor.");
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !acequia_core::PublicUnicast::is_public_unicast(&ip) {
            return Some(
                "Esa dirección es privada o local: los webhooks van a direcciones públicas o de la red.",
            );
        }
    } else if host == "localhost" || host.ends_with(".localhost") {
        return Some(
            "Esa dirección es privada o local: los webhooks van a direcciones públicas o de la red.",
        );
    }
    match scheme.to_ascii_lowercase().as_str() {
        "https" => None,
        "http" => Some("Usá https://. Solo los dispositivos de la red reciben por http://."),
        _ => Some("La URL empieza con https://."),
    }
}

impl MockWorld<'_> {
    /// Owners of the organization (approvals need two or more).
    pub fn owners(&mut self, owners: u32) {
        self.0.integrations.owners = owners;
        if owners < 2 {
            self.0.integrations.pending.clear();
        }
    }

    /// The viewer's roles.
    pub const fn roles(&mut self, roles: AdminRoles) {
        self.0.status.admin = Some(roles);
    }

    /// "Admin de personas crea tokens".
    pub const fn people_admins_create_tokens(&mut self, on: bool) {
        self.0.settings.people_admins_create_tokens = on;
    }

    /// No tokens (K01).
    pub fn clear_tokens(&mut self) {
        self.0.integrations.tokens.clear();
        self.0.integrations.pending.clear();
    }

    /// No webhooks (W01).
    pub fn clear_webhooks(&mut self) {
        self.0.integrations.webhooks.clear();
        self.0.integrations.deliveries.clear();
    }

    /// Another owner approves the pending token `name`: its author may see
    /// it once within 24 hours (K15).
    pub fn approve_token(&mut self, name: &str) {
        let integrations = &mut self.0.integrations;
        let Some(pos) = integrations
            .pending
            .iter()
            .position(|(p, _)| p.name == name)
        else {
            return;
        };
        let (pending, spec) = integrations.pending.remove(pos);
        let id = TokenId(integrations.fresh());
        integrations.tokens.insert(
            0,
            Token {
                networks: spec.networks.clone(),
                lifetime: spec.lifetime,
                created: Ago(600),
                state: TokenState::Unclaimed,
                expires_in: None,
                claim_left: Some(DAY),
                approved_by: Some("marta".into()),
                ..token(
                    id.0,
                    &pending.name,
                    spec.role,
                    &spec.scopes,
                    &pending.author,
                )
            },
        );
    }

    /// The next webhook test answers `status` in `ms`, or fails with
    /// `error`.
    pub const fn webhook_test_answers(&mut self, answer: Result<(u16, u32), DeliveryError>) {
        self.0.integrations.test_answer = answer;
    }

    /// The webhook `name` was paused after 3 days of failures (W11).
    pub fn webhook_paused_for_failures(&mut self, name: &str) {
        if let Some(w) = self
            .0
            .integrations
            .webhooks
            .iter_mut()
            .find(|w| w.name == name)
        {
            w.paused = Some(Paused::Failing);
            w.failing_since = Some(Ago(3 * DAY.unsigned_abs()));
            w.queued = 142;
        }
    }

    /// The webhook `name` waits for its author to see its secret.
    pub fn webhook_secret_claimable(&mut self, name: &str) {
        if let Some(w) = self
            .0
            .integrations
            .webhooks
            .iter_mut()
            .find(|w| w.name == name)
        {
            w.secret_claim_left = Some(DAY);
        }
    }
}
