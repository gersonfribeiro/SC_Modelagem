# Plano de Ação V5: Ecossistema Software Center (SC)

| Campo | Valor |
| --- | --- |
| **Documento** | Plano de Ação V5 — Ecossistema Software Center (SC) |
| **Versão** | 5.0 |
| **Status** | Aprovado para implementação (supersede V4 nos tópicos de segurança de tokens e segredos) |
| **Autor** | Equipe de Arquitetura |
| **Escopo** | SC CP (Control Plane), SC SSO (Identity Provider), SC AG (Auth Gateway), Aplicações Clientes e Motores Nativos |
| **Documentos base** | Plano de Ação V4; Revisão técnica de segurança (debate multi-agente) |

---

## Sumário executivo

A **V5** não altera a arquitetura macro da V4 (componentes, HA, fluxos de sessão e billing permanecem válidos). Ela **endurece e formaliza o plano de segurança de tokens, segredos e revogação**, incorporando as decisões do debate técnico:

1. **Taxonomia formal de segredos** (§1): credenciais inbound são **hasheadas** (SHA-256); credenciais outbound são **criptografadas** (AES-256-GCM com Master Key em KMS). Hash e criptografia têm finalidades opostas e nunca se misturam.
2. **Licença nunca trafega por requisição** (§3): a chave M2M só é apresentada no fluxo OAuth2 `client_credentials`; todo tráfego subsequente usa token de curtíssima duração.
3. **ADR de formato de token: JWS com claims mínimas** (§4): assinatura RS256/ES256 via JWKS. JWE rejeitado por custo/complexidade — nenhuma claim sensível ou PII entra no payload.
4. **TTL do token como mecanismo primário de revogação** (§6): tokens S2S vivem 60s–5min; a janela máxima de abuso pós-revogação é o próprio TTL. Pub/Sub acelera casos de incidente.
5. **Cache duplo com TTL inteligente de faturamento** (§7): contexto de licença cacheado até o vencimento da fatura vigente; status de vigência verificado apenas na emissão do token.
6. **Rate limit por usuário × tenant** (§8): o contador que estoura limite no Tenant A continua prestando serviço no Tenant B.
7. **Endurecimentos complementares** (§9): `jti`, rotação JWKS com overlap, pinning de algoritmo, redação de logs, clock skew e auditoria de emissão append-only.

---

## Mudanças V4 → V5

| # | Tema V4 | Problema identificado | Correção na V5 | Seção |
| --- | --- | --- | --- | --- |
| C-11 | Chaves "hasheadas" genéricas | Hash em credencial outbound impede uso; criptografia em credencial inbound amplia superfície de vazamento | Taxonomia de duas classes: inbound = hash unidirecional; outbound = AES-256-GCM + KMS | §1 |
| C-12 | Licença identificada por header por requisição (`X-License-Key`) | O identificador perene **é um token disfarçado**: interceptável e reutilizável | Licença só aparece no `client_credentials`; tráfego subsequente só com token curto | §3 |
| C-13 | "Payload criptografado com hash" (V4 implícito) | Conceito inválido: hash é unidirecional | **JWS assinado (RS256/ES256)**, claims mínimas sem PII; JWE rejeitado por ADR | §4 |
| C-14 | Revogação dependia só de pub/sub Redis | Se Redis falhar, janela de abuso indefinida | TTL curto do token passa a ser o bound primário; pub/sub vira acelerador | §6 |
| C-15 | Validação de inadimplência por requisição ou cache fixo 60s | Overhead desnecessário quando fatura está paga por 30 dias | Cache de contexto com **TTL inteligente alinhado ao ciclo de cobrança**; verificação de status só na emissão | §7 |
| C-16 | Rate limit por `tenant:app:ip` | Usuário legítimo (ex.: contador multi-tenant) bloqueia IP compartilhado e afeta tenants não relacionados | Rate limit **adicional por usuário×tenant** com chaves independentes | §8 |
| C-17 | Rotação de chave de assinatura JWT não especificada | Troca de chave derrubaria tokens válidos ou exigiria invalidação global | JWKS multi-chave com `kid` e período de overlap | §9.2 |

---

## 1. Taxonomia de Segredos (NOVA)

Regra fundamental: **hash para o que você só compara; criptografia reversível para o que você precisa recuperar**.

| Classe | Exemplos no ecossistema | Armazenamento | Uso em runtime | Vazou o banco? |
| --- | --- | --- | --- | --- |
| **Inbound — autenticação de licença** | Client Secret de `LICENCAS_M2M`, secrets de clientes OIDC | **SHA-256 puro** + `key_prefix` (8 chars) para lookup indexado | Constant-time compare na troca por token | Ilegível; sem brute-force viável (chaves ≥256 bits CSPRNG) |
| **Outbound — integrações de terceiros** | Token Cloud API (Meta), credenciais Iugu/Asaas, FocusNFe, TSA | **AES-256-GCM** (envelope encryption); Master Key no **KMS/Secrets Manager**, nunca no banco nem em env | Descriptografado em memória sob demanda, cacheado com TTL inteligente (§7) | Ilegível sem a Master Key do cluster |
| **Chaves de assinatura (JWT)** | Par assimétrico RS256/ES256 da SSO | Keystore protegido / KMS; pública publicada em **JWKS** | Assinatura (privada, só SSO) e validação (pública, qualquer serviço) | Rotação imediata via overlap de `kid` |
| **Sessão de usuário** | `session_id` opaco | Server-side (Postgres/Redis), cookie HttpOnly | Lookup por ID opaco | IDs sem valor fora do servidor |

Invariantes:

1. Nenhuma classe de segredo em texto claro em logs, telemetria, traces ou repositório (estende DR/NFR-04).
2. Geração de chaves sempre com CSPRNG ≥ 256 bits; formato `sc_<ambiente>_<base62>` permite detecção por secret scanning e derivação do `key_prefix`.
3. A Master Key de envelope encryption é rotacionada com re-criptografia lazy (re-encripta no próximo acesso, sem big-bang).

## 2. Modelo de dados — alterações

```mermaid
erDiagram
    LICENCAS_M2M {
      bigint id_licenca PK
      bigint id_tenant FK
      string client_id UK
      string key_hash "SHA-256 do secret"
      string key_prefix "8 chars - lookup indexado"
      string status "ATIVA|REVOGADA|EXPIRADA"
      datetime expires_at
      bigint rotated_from FK "Rolling Keys"
    }
    SEGREDOS_OUTBOUND {
      bigint id_segredo PK
      string provedor "META_WHATSAPP|IUGU|ASAAS|FOCUSNFE|TSA"
      binary valor_cifrado "AES-256-GCM"
      string key_version "versao da Master Key"
      datetime rotacionado_em
    }
    LICENCAS_M2M ||--o{ LICENCAS_M2M : "rotated_from (rolling)"
```

---

## 3. Princípio: a licença nunca trafega por requisição

A licença M2M (`client_id` + secret) é apresentada **uma única vez**, no POST `/token` do fluxo `client_credentials` (mTLS obrigatório). A partir daí:

- Toda requisição aos motores e aplicações carrega apenas o **token interno de curtíssima duração** (§4).
- Não existe header `X-License-Key` nem equivalente em nenhum contrato de API.
- Benefício direto: interceptar tráfego de uma operação expõe um token com TTL ≤ 5min e escopo mínimo — nunca a credencial perene.

```mermaid
sequenceDiagram
    participant TEN as Sistema do Tenant (S2S)
    participant AG as SC AG (borda, mTLS)
    participant CP as SC CP (validações)
    participant MOT as Motor / App (downstream)

    TEN->>AG: POST /oauth2/token (client_id + secret, mTLS)
    AG->>CP: Resolve licença (key_prefix -> key_hash), valida: ativa? contrato? inadimplente? read-only? scopes RBAC?
    CP-->>AG: contexto resolvido (cacheável, §7)
    AG-->>TEN: access_token (JWS, TTL 60s-5min) + expires_in
    TEN->>AG: Requisição de negócio (Bearer token)
    AG->>AG: valida assinatura JWKS + aud + exp + jti (em memória)
    AG->>MOT: forward com Authorization: Bearer + X-Tenant-ID
    MOT-->>AG: resposta
```

Respostas de falha na emissão são **uniformes (`401` genérico)**: nunca revelar se a causa foi secret errado, licença revogada ou contrato suspenso (anti-enumeração; estende DR-08 ao fluxo M2M).

---

## 4. ADR-001 — Formato de token: JWS com claims mínimas

**Contexto:** os tokens emitidos pela borda circulam exclusivamente dentro do perímetro de rede da plataforma (EKS/rede privada). Nenhum token sai para ambiente não controlado.

**Decisão:** **JWS assinado (RS256 ou ES256)**. JWE rejeitado.

**Claims permitidas (fechadas — qualquer claim extra rejeitada em code review):**

```json
{
  "iss": "https://sso.softwarecenter",
  "sub": "<client_id da licença OU id_usuario_logico>",
  "aud": "<application_key do motor/app destino>",
  "tenant": "<subdominio do tenant>",
  "scopes": ["invoice.facturas.read"],
  "iat": 1750000000,
  "exp": 1750000300,
  "jti": "<uuid v4>"
}
```

**Justificativa:**

| Critério | JWS (escolhido) | JWE (rejeitado) |
| --- | --- | --- |
| Custo de CPU por validação | Baixo (1 verificação de assinatura) | Alto (decrypt + verify aninhados) |
| Exposição se interceptado dentro do perímetro | Payload legível, mas sem PII e com TTL ≤ 5min | Ilegível |
| Complexidade operacional | Biblioteca padrão (Nimbus JOSE/jose4j) | Dupla chave, rotação de KEK, debugging difícil |
| Necessidade real | Não há claims sensíveis — sensibilidade mora no servidor | Superdimensionado |

Regras de validação em todos os serviços downstream:

1. **Pinning de algoritmo**: aceitar somente `RS256`/`ES256`; rejeitar `none`, HS* e algoritmos não declarados (mitiga algorithm confusion attack).
2. Validar `iss`, `aud` (contra a própria application_key), `exp` e `nbf` com **tolerância de clock skew de 30s** entre réplicas.
3. `jti` registrado em cache local com TTL = TTL do token (detecção de replay intra-janela).
4. Claims fora do schema acima → `401`.

---

## 5. Emissão e validação em memória

O caminho quente do SC AG para validar um token recebido:

1. Parse do JWS → extrai `kid`.
2. Verificação de assinatura com a chave pública em **cache local em memória** (JWKS refresh assíncrono a cada 15min + push de invalidação via pub/sub).
3. Checagem de revogação: lista local de `jti`/`client_id` revogados (populada por pub/sub, §6).
4. Autorização por claims (`tenant`, `scopes`) contra o recurso pedido.

**Nenhum passo toca banco ou Redis.** Banco e Redis só participam da emissão (§7). Overhead alvo: < 1ms por validação (coerente com NFR-03).

---

## 6. Modelo de revogação em três camadas

| Camada | Mecanismo | Janela máxima de exposição |
| --- | --- | --- |
| **1. TTL do token** | 60s–5min por emissão | Sempre ≤ TTL — bound garantido mesmo com total falha de infra |
| **2. Verificação na emissão** | Status da licença/contrato/fatura conferido a cada novo `/token` | Tokens existentes continuam até expirar (≤ TTL); novos já nascem bloqueados |
| **3. Pub/Sub de incidente** | `revoke:{client_id}` e `revoke:jti:{id}` no Redis; AG replica para lista local | Segundos — usado para vazamento confirmado e botão de pânico (UC-017) |

A camada 1 é a inovação central da V5: **revogação instantânea deixa de ser requisito de disponibilidade do Redis** porque o dano máximo de qualquer falha de propagação é limitado pelo TTL. O §6.6 da V4 permanece, mas rebaixado de "mecanismo crítico" para "acelerador de incidente".

---

## 7. Cache duplo com TTL inteligente de faturamento

Dois caches com ciclos de vida distintos no SC AG:

### 7.1 Cache de contexto de licença (lento)

Contém: scopes efetivos (RBAC), cargos da Service Account, referências de contratos, flags read-only, e o material descriptografado de segredos outbound quando aplicável.

- **TTL inteligente**: `TTL = min(teto_configurável (padrão 24h), segundos até o próximo evento de cobrança da fatura vigente)`.
  - Fatura paga, vencimento em 30 dias → contexto cacheado por ~24h (teto). Zero consultas de inadimplência nesse período.
  - Fatura vence em 2h → TTL de 2h; a próxima renovação de contexto coincide com o evento de cobrança.
  - Fatura vencida/grace period → TTL mínimo (60s).
- Eventos da SC Billing (`invoice.paid`, `invoice.failed`, suspensão de contrato) publicam invalidação dirigida no Redis — coerente com §13.5 da V4 (lockout na borda).

### 7.2 Cache de status de vigência (rápido)

Chave `vigencia:{client_id}` → `ATIVO|BLOQUEADO|READ_ONLY`. Consultado **apenas na emissão de token** (não a cada requisição proxy). TTL ≤ 60s. Escrito pela SC CP sempre que contrato/fatura mudam de estado.

Resultado: uma licença ativa e adimplente gera **custo de consistência próximo de zero**; uma licença bloqueada deixa de emitir tokens em ≤ 60s; tokens já emitidos morrem em ≤ 5min (camada 1 do §6).

---

## 8. Rate limit multi-tenant por usuário (refinamento da REQ-009)

A V4 já isola por `tenant:app:ip`. A V5 adiciona isolamento por **identidade autenticada**, resolvendo o cenário do contador que atende vários tenants:

```text
Redis
├── rate:schema:v1:{tenant}:{app}                    -> { permit, window, burst }
├── rate:ip:schema:v1:{tenant}:{app}:{ip}           -> contador anônimo/borda
└── rate:user:schema:v1:{tenant}:{app}:{user_id}     -> contador por usuário autenticado
```

Regras:

1. A chave inclui `{tenant}`: o usuário `contador@escritorio.com` que estoura o limite no **Tenant A** continua operando normalmente no **Tenant B** — a aplicação de contabilidade loga o mesmo usuário como membro de outro tenant e as chaves nunca se cruzam.
2. Limites por usuário são resolvidos das regras do contrato (schema) + defaults globais; o `user_id` vem da claim `sub` do JWT de sessão/membership, nunca informado pelo browser.
3. Ordem de avaliação na borda: schema → `rate:ip` (antes da autenticação, protege contra flood) → `rate:user` (após autenticação).
4. Resposta `429` com `Retry-After` e corpo genérico (sem indicar qual camada estourou).
5. Bloqueio de IP agressivo permanece restrito à camada `rate:ip` com lockout progressivo (§12 V4 inalterado).

---

## 9. Endurecimentos complementares (checklist fechado)

### 9.1 Replay e integridade
- [x] `jti` único por token + deduplicação em cache local (§4).
- [x] TTL ≤ 5min para todo token S2S (§6).
- [x] Pinning de algoritmo na validação (§4).
- [x] Clock skew tolerance 30s documentada nas libs de validação.

### 9.2 Chaves de assinatura (JWKS)
- [x] Rotação com **overlap**: nova chave (`kid` B) começa a assinar enquanto `kid` A permanece publicada até expirarem todos os tokens assinados por ela (≥ TTL máximo + skew).
- [x] Downstream resolve `kid` do header; `kid` desconhecido → refresh de JWKS uma vez → senão `401`.
- [x] Chave privada existe somente na SC SSO.

### 9.3 Observabilidade segura
- [x] Redação obrigatória de headers `Authorization`, cookies e corpos de `/token` em logs, traces e telemetria WebSocket.
- [x] Auditoria de emissão **append-only**: `licenca/client_id`, IP origem, resultado, motivo de recusa (código interno, não exposto), timestamp — insumo forense se uma chave vazar.
- [x] Alerta P2: pico de falhas de emissão por `key_prefix` (indicador de brute-force/vazamento).

### 9.4 Ciclo de vida de credencial
- [x] Rolling Keys UC-016 (V4) mantido; agora com `key_prefix` para transição auditável.
- [x] Secret de cliente OIDC segue a mesma classe inbound (hash) da §1.
- [x] Expiração opcional por chave (`expires_at`) para credenciais de integradores temporários/sandbox.

---

## 10. Impacto nos requisitos

| ID | Novo/Alterado | Descrição | Prioridade | Componente |
| --- | --- | --- | --- | --- |
| REQ-016 | Novo | Taxonomia de segredos: inbound hasheado (SHA-256 + prefix), outbound cifrado (AES-256-GCM + KMS) | Must | SC CP |
| REQ-017 | Novo | Licença M2M só trafega no fluxo `client_credentials`; proibidos headers de licença em APIs | Must | SC AG |
| REQ-018 | Novo | Token interno JWS RS256/ES256, claims mínimas (ADR-001), TTL ≤ 5min, `jti` | Must | SC AG + SSO |
| REQ-019 | Altera REQ-012 | Revogação em 3 camadas: TTL + verificação na emissão + pub/sub de incidente | Must | SC AG + CP |
| REQ-020 | Novo | Cache duplo com TTL inteligente alinhado ao ciclo de faturamento | Must | SC AG + Billing |
| REQ-021 | Altera REQ-009 | Rate limit adicional por `tenant:app:user_id` com chaves independentes por tenant | Must | SC AG |
| REQ-022 | Novo | JWKS com rotação overlap por `kid`; pinning de algoritmo e clock skew 30s em toda validação | Must | SC SSO + downstream |
| REQ-023 | Novo | Auditoria append-only de emissão de token + alerta de pico de falha por prefixo | Should | SC CP + AG |

Matriz de ameaças consolidada (aditiva à §5 da V4):

| Ameaça | Vetor | Mitigação (V5) | Criticidade |
| --- | --- | --- | --- |
| Interceptação de licença perene | Tráfego repetido com header de licença | Licença só no `client_credentials` (§3) | CRÍTICA |
| Payload de token inspecionado | Base64 decodável | Aceito por design: claims mínimas sem PII + TTL curto (ADR-001) | BAIXA |
| Algorithm confusion / `alg:none` | JWT forjado | Pinning de algoritmo (§4) | CRÍTICA |
| Replay intra-janela | Token capturado reusado | `jti` + TTL ≤ 5min (§4, §6) | ALTA |
| Abuso pós-revogação com Redis caído | Falha de infraestrutura | Camada 1 (TTL) independe de Redis (§6) | ALTA |
| Brute-force de licença | Endpoint `/token` | Uniformidade 401 + rate limit `rate:ip` + alerta por prefixo (§9.3) | ALTA |
| Contaminar tenant vizinho via limite | Contador multi-tenant | Chave de rate por `tenant:user` (§8) | MÉDIA |
| Derruba integração ao rotacionar chave de assinatura | Rotação JWKS | Overlap por `kid` (§9.2) | ALTA |

---

## 11. Roadmap de incorporação

As entregas da V5 encaixam nas fases da V4 sem criar fase nova:

| Fase V4 | Incremento V5 |
| --- | --- |
| Fase 0 — Fundação | Taxonomia de segredos (REQ-016); KMS/Secrets Manager; JWKS com overlap (REQ-022) |
| Fase 1 — Identidade & Sessão | Emissor JWS claims mínimas (REQ-018); auditoria de emissão (REQ-023) |
| Fase 2 — Catálogo & RBAC | Fluxo M2M sem header de licença (REQ-017); rate limit por usuário (REQ-021) |
| Fase 4 — Motores | Revogação 3 camadas (REQ-019); cache duplo com TTL de faturamento (REQ-020) |

---

## 12. Documentos por componente

Os planos de linha de frente detalhados por componente acompanham esta versão:

| Componente | Documento | Responsabilidade central neste plano |
| --- | --- | --- |
| SC CP | `SC CP/Plano - SC CP (Control Plane).md` | Dono da taxonomia de segredos, ciclo de vida de licenças, publicação de vigência e eventos de billing |
| SC AG | `SC AG/Plano - SC AG (Auth Gateway).md` | Emissão/validação do token JWS, caches duplos, revogação 3 camadas, rate limit por usuário |
| SC SSO | `SC SSO/Plano - SC SSO (Identity Provider).md` | Custódia da chave privada de assinatura, JWKS, registry de clientes OIDC, sessões e MFA |
