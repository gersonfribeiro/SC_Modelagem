# Plano — SC SSO (Identity Provider)

| Campo | Valor |
| --- | --- |
| **Componente** | SC SSO — Identity Provider / Authorization Server OIDC |
| **Versão base** | Plano de Ação V5 (ecossistema) |
| **Tecnologia** | Spring Authorization Server + PostgreSQL |
| **Responsabilidade em uma frase** | Custódia da identidade e da chave de assinatura: autentica usuários (senha/Google/MFA), emite sessões e tokens OIDC, publica JWKS e mantém o registry de clientes. |

---

## 1. Responsabilidades

| Domínio | Responsabilidade |
| --- | --- |
| Identidade | Ciclo `PENDING → ACTIVE → BLOCKED`, soft-delete, verificação de e-mail, recuperação (DR-02) |
| Autenticação | Senha branco-label, Google (`id_token` validado), MFA TOTP/WhatsApp/E-mail (UC-002/003) |
| Sessões | `AUTH_SESSIONS` opacas; revalidação sem renovação de expiração (limitação formal da skill `sc`) |
| OAuth2/OIDC | `authorization_code + PKCE` para apps nativas; `client_credentials` para M2M/BFF |
| Registry de clientes | `OAUTH2_CLIENTS`: client_id, secret **hasheado** (classe inbound), redirects, origens CORS |
| Chaves de assinatura | Custódia exclusiva do par RS256/ES256; publicação JWKS com rotação overlap (REQ-022) |

## 1.1 O que a SC SSO NÃO faz

- Não conhece regras de negócio (tenants, contratos, billing — papéis da SC CP).
- Não valida cookies de aplicação nem faz proxy (papel do SC AG).
- Não guarda credencial outbound de terceiros (papel da SC CP).

---

## 2. Custódia das chaves de assinatura (diferencial V5)

### 2.1 Rotação com overlap por `kid`

```mermaid
sequenceDiagram
    participant SSO as SC SSO
    participant JWKS as JWKS endpoint
    participant AG as Consumidores (AG/motores)

    Note over SSO: Gera par B (kid B)
    SSO->>JWKS: publica { kid A, kid B }
    SSO->>SSO: passa a assinar novos tokens com kid B
    AG->>JWKS: refresh (detecta kid B)
    Note over SSO: aguarda expirar todos os tokens assinados por A (TTL max + skew)
    SSO->>JWKS: remove kid A
```

Regras:

1. A chave privada **nunca** sai da SSO (keystore/KMS); consumidores só conhecem o JWKS público.
2. Período mínimo de overlap = TTL máximo de token emitido + clock skew (30s).
3. Rotação automática programada (ex.: 90 dias) + rotação emergencial via procedimento documentado.
4. Endpoint JWKS cacheável (CDN ok); consumidores fazem refresh 15min + push pub/sub.

### 2.2 Emissão conforme ADR-001

Tokens emitidos pela SSO seguem o mesmo schema fechado de claims mínimas (sem PII além do identificador lógico). Qualquer claim nova exige alteração do ADR.

---

## 3. Registry de clientes

| Tipo de cliente | Credencial | Classe de segredo | Uso |
| --- | --- | --- | --- |
| BFF de aplicação cliente | HTTP Basic (client_id + secret) | Inbound — SHA-256 hash | Fluxos de sessão (§6.1 V4) |
| App OIDC nativa | `authorization_code + PKCE`; secret opcional/confidencial | Inbound | Login direto na SSO |
| Licença M2M (Service Account) | `client_id` + secret espelhado de `LICENCAS_M2M` | Inbound — hash; plaintext exibido uma vez | `client_credentials` na borda (SC AG) |
| Tenant Zero (System Client) | Credencial interna com role `SYSTEM_INTERNAL` | Inbound | Dogfooding, isento de metering |

Regras:

1. Nenhum secret persistido em claro; rotação segue rolling keys (UC-016) com período de convivência.
2. Redirect URIs e origens CORS são validadas por igualdade exata (sem wildcard) — coerente com DR-10.

---

## 4. Fluxos de sessão (retidos da V4, resumo)

- Login BFF → sessão opaca + contexto (UC-001); Google (UC-002); MFA OTP uso único/TTL 10min (UC-003).
- Refresh token rotativo com `family_id`: reuso de token já rotacionado revoga toda a família (detecção de roubo).
- Logout idempotente revoga sessão + família de refresh (UC-006.3 V4).
- Falhas sempre genéricas (DR-08).

---

## 5. Endpoints principais

| Método | Endpoint | Descrição |
| --- | --- | --- |
| GET | `/.well-known/openid-configuration` | Discovery |
| GET | `/.well-known/jwks.json` | JWKS público (multi-kid durante overlap) |
| POST | `/oauth2/token` | `authorization_code+PKCE` e `client_credentials` |
| POST | `/oauth2/introspect` | Introspecção interna (reference tokens, se adotados) |
| POST | `/oauth2/revoke` | Revogação de token/família |
| GET/POST | `/authorize`, login, MFA, recuperação | Fluxos browser branco-label |

---

## 6. Segurança operacional

- Rate limit de login por `tenant:app:ip` + lockout progressivo (na borda, SC AG; SSO aplica lockout por conta).
- Auditoria append-only de eventos de autenticação (login, MFA, reset, emissão) com IP e UA — sem segredos.
- Banco dedicado (isolado do banco da SC CP); backup contínuo + WAL (NFR-08).
- Alertas: pico de resets de senha, falha de rotação JWKS, tentativa de assinatura com `kid` inexistente.

---

## 7. Critérios de aceite

- [ ] Fase 0–1: JWKS multi-kid com overlap testado (rotação sem quebrar tokens válidos); registry com secrets hasheados.
- [ ] Fase 1: pipeline de login/MFA/recuperação aprovado nos UC-001/004/005/006.
- [ ] Fase 2: `client_credentials` da licença M2M operando com escopos mínimos; teste de rotação de secret sem downtime.
