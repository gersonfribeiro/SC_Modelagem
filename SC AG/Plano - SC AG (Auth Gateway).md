# Plano — SC AG (Auth Gateway)

| Campo | Valor |
| --- | --- |
| **Componente** | SC AG — Auth Gateway |
| **Versão base** | Plano de Ação V5 (ecossistema) |
| **Tecnologia** | Spring Cloud Gateway (replicado ≥2, multi-AZ) + Redis + cache local in-memory |
| **Responsabilidade em uma frase** | Ponto único de entrada: emite e valida o token interno JWS com claims mínimas, aplica revogação em 3 camadas, caches duplos com TTL inteligente e rate limit por usuário×tenant. |

---

## 1. Responsabilidades

| Domínio | Responsabilidade |
| --- | --- |
| Borda S2S | Termina mTLS; único ponto onde a licença M2M aparece (`client_credentials`, REQ-017) |
| Emissão de token | JWS RS256/ES256, claims mínimas, TTL ≤ 5min, `jti` (ADR-001) |
| Validação | Assinatura via JWKS em memória, `aud`/`iss`/`exp`/`jti`, pinning de algoritmo — **sem tocar banco/Redis no caminho quente** |
| Proxy | Injeta `Authorization: Bearer` + `X-Tenant-ID`; downstream só sabe ler JWT (§6.4 V4) |
| Sessão web | Cookie `sc_sid` opaco + double-submit CSRF (§5.2 V4 inalterado) |
| CORS & Rate limit | Dinâmicos via Redis; rate adicional por `tenant:app:user_id` (REQ-021) |
| Resiliência | HA multi-AZ, circuit breaker, modo degradado com cache local (§5.3 V4) |

---

## 2. Fluxo de emissão (`POST /oauth2/token`)

```mermaid
sequenceDiagram
    participant TEN as Sistema do Tenant
    participant AG as SC AG
    participant LC as Cache local (contexto)
    participant RD as Redis (vigencia)
    participant CP as SC CP (cache miss)

    TEN->>AG: client_id + secret (mTLS)
    AG->>AG: key_prefix -> hash -> constant-time compare
    alt contexto em cache local
        AG->>LC: contexto da licença
    else miss
        AG->>RD: vigencia:{client_id} (<=60s)
        AG->>CP: GET /internal/v1/licencas/{clientId}/contexto
        AG->>LC: armazena com TTL inteligente (§7 V5)
    end
    AG->>AG: status ATIVO? contrato ativo? read-only? scopes RBAC?
    AG-->>TEN: access_token (JWS, TTL 60s-5min) ou 401 genérico
```

Regras de emissão:

1. Falha é sempre `401` genérico + registro assíncrono no ledger da CP (motivo interno nunca exposto).
2. `read-only` na licença → token emitido apenas com scopes de leitura (não há recusa silenciosa depois).
3. TTL do token: default 300s; configurável por aplicação até o mínimo de 60s.

---

## 3. Caminho quente de validação (proxy)

Ordem fixa, tudo em memória:

1. Parse JWS → `kid`.
2. Assinatura com chave pública local (JWKS refresh 15min + push pub/sub).
3. Pinning de algoritmo (`RS256`/`ES256` apenas); skew 30s.
4. Dedup `jti` (cache local, TTL = TTL do token).
5. Lista local de revogação (alimentada por `revoke:*`).
6. Autorização por claims (`tenant`, `scopes`) contra rota/recurso.
7. Rate limit: schema → `rate:ip` → `rate:user`.
8. Forward com headers enriquecidos.

Overhead alvo < 1ms (NFR-03). Nenhum passo consulta Postgres.

---

## 4. Caches duplos

### 4.1 Contexto de licença (lento)

- Conteúdo: scopes efetivos, cargos da Service Account, flags read-only, referências de contrato.
- **TTL inteligente**: `min(24h, segundos até o próximo evento de cobrança)` — fatura paga por 30 dias = zero revalidações no período; fatura vencida/grace = TTL mínimo 60s.
- Invalidado por `invalidate:contexto:{client_id}` e eventos de billing.

### 4.2 Vigência (rápido)

- Chave `vigencia:{client_id}` escrita pela SC CP, TTL ≤ 60s, lida **só na emissão**.
- Combinada com TTL do token garante: bloqueio efetivo em ≤ 60s para novas emissões e ≤ 5min para tokens existentes — mesmo com Redis caído (aí, ≤ TTL do token).

---

## 5. Revogação em 3 camadas (dono operacional)

| Camada | Onde vive | Ação do AG |
| --- | --- | --- |
| TTL do token | Próprio token | Nenhuma — bound natural |
| Verificação na emissão | Redis vigencia + contexto | Recusa nova emissão quando `BLOQUEADO`/`REVOGADA` |
| Pub/Sub incidente | `revoke:{client_id}` / `revoke:jti:{id}` | Replica para lista local; rejeita mesmo tokens não expirados (UC-017) |

Modo degradado (Redis off): camadas 1 e lista local continuam; emissões novas exigem fallback ao cache local do contexto com alerta P1 (coerente §5.3/5.4 V4).

---

## 6. Rate limit por usuário×tenant (REQ-021)

```text
rate:schema:v1:{tenant}:{app}                  -> { permit, window, burst }
rate:ip:v1:{tenant}:{app}:{ip}                 -> avaliado antes da autenticação
rate:user:v1:{tenant}:{app}:{user_id}          -> após autenticação; user_id = claim sub
```

1. `{user_id}` sempre da claim interna — nunca header informável pelo browser.
2. Estourar limite como usuário no Tenant A não afeta o mesmo usuário no Tenant B (chave contém tenant) — cenário do contador multi-tenant.
3. `429` com `Retry-After` e corpo uniforme, sem indicar qual camada estourou.

---

## 7. Segurança operacional

- Redação obrigatória de `Authorization`, cookies e corpos de `/token` em todos os logs/traces/telemetria.
- Nunca logar secret, chave privada, certificado ou licença.
- Métricas: taxa de 401 em `/token` por prefixo (alimenta alerta P2 da CP), p99 de validação, hit-ratio dos dois caches.

---

## 8. Critérios de aceite

- [ ] Fase 0–1: validador JWS com pinning + skew 30s + dedup `jti` em todos os handlers; teste de replay e de `alg:none` no pipeline.
- [ ] Fase 2: rate `rate:user` ativo; teste E2E do contador multi-tenant (limite no Tenant A, acesso normal no Tenant B).
- [ ] Fase 4: TTL inteligente observável em métrica (`ttl_restante_contexto` vs `vencimento_fatura`); game day de revogação com Redis deliberadamente caído expondo bound de TTL.
