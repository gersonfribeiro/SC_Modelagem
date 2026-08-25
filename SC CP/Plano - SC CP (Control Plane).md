# Plano — SC CP (Control Plane)

| Campo | Valor |
| --- | --- |
| **Componente** | SC CP — Control Plane |
| **Versão base** | Plano de Ação V5 (ecossistema) |
| **Tecnologia** | Java 21 + Spring Boot 3 + JPA + Flyway + PostgreSQL |
| **Responsabilidade em uma frase** | Dono do negócio: tenants, contratos, RBAC, catálogo, licenças M2M, billing — e da **taxonomia de segredos** e dos eventos que governam a borda. |

---

## 1. Responsabilidades

### 1.1 O que a SC CP faz

| Domínio | Responsabilidade |
| --- | --- |
| Tenancy & Contratos | MSA, aditivos (`CONTRATO_ITENS`), aplicação exclusiva, status de contratos |
| RBAC & Manifesto | Cargos como alias, projetos, permissões versionadas por manifesto (UC-007/UC-008) |
| Licenças M2M | Ciclo de vida completo: geração (CSPRNG ≥256 bits), hash, rolling keys, revogação (UC-016/017) |
| Billing | Metering com congelamento de preço, fatura única pós-paga, lockout por inadimplência (§13.5 V4) |
| Segredos outbound | Custódia cifrada (AES-256-GCM) das credenciais Meta/Iugu/Asaas/FocusNFe/TSA (REQ-016) |
| Publicação para a borda | Estado de vigência e regras CORS/rate-limit publicados no Redis |

### 1.2 O que a SC CP NÃO faz

- Não valida tokens JWT nem cookies de sessão (papéis do SC AG / SC SSO).
- Não fica no caminho quente das requisições de negócio (só na emissão e nos eventos).
- Nunca conhece plaintext de credencial inbound após o momento da geração (exibe uma única vez ao admin).

---

## 2. Taxonomia de segredos (dono: SC CP)

| Classe | Entidade | Tratamento |
| --- | --- | --- |
| Inbound (licenças) | `LICENCAS_M2M.key_hash`, `OAUTH2_CLIENTS.client_secret_hash` | SHA-256 + `key_prefix` (8 chars) indexado; comparação constant-time é papel do AG/SSO; CP só gera, armazena hash e revoga |
| Outbound (terceiros) | `SEGREDOS_OUTBOUND.valor_cifrado` | AES-256-GCM envelope; Master Key no KMS/Secrets Manager; `key_version` para rotação lazy |
| Assinatura | Keystore da SSO | Custodiado pela SC SSO, não pela CP |

Regras:

1. Plaintext de credencial outbound descriptografado apenas em memória, sob demanda, nunca serializado nem logado.
2. Rotação de Master Key: re-encriptação lazy no próximo acesso; alerta se versões antigas persistirem > ciclo definido.
3. Geração de licença retorna o plaintext **uma única vez** na resposta da criação; UI exige confirmação explícita de armazenamento.

---

## 3. Ciclo de vida da licença M2M

```mermaid
stateDiagram-v2
    [*] --> ATIVA: geração (hash + prefix persistidos)
    ATIVA --> ATIVA: rolling key (nova chave herda vínculos RBAC)
    ATIVA --> REVOGADA: botão de pânico / rotação concluída
    ATIVA --> EXPIRADA: expires_at alcançado
    REVOGADA --> [*]
    EXPIRADA --> [*]
```

Ações acopladas a cada transição:

1. **Geração/Rolling**: persiste `key_hash`, `key_prefix`, vínculos RBAC herdados; publica contexto novo para cache.
2. **Revogação**: soft-delete no banco + evento `revoke:{client_id}` no Redis + inativação no registry da SSO (se cliente OIDC).
3. **Expiração**: job diário varre `expires_at` e dispara o mesmo pipeline da revogação.

---

## 4. Publicações para a borda (contrato interno com SC AG)

Canal Redis — chaves versionadas por schema (padrão §5.4 V4):

```text
vigencia:{client_id}                 -> ATIVO | BLOQUEADO | READ_ONLY        (TTL <= 60s)
cors:schema:v1:{tenant}:{app}       -> ["https://app.exemplo.com"]
rate:schema:v1:{tenant}:{app}       -> { permit, window, burst }
revoke:{client_id}                  -> evento pub/sub de incidente
invalidate:contexto:{client_id}     -> evento pub/sub de mudança de RBAC/contrato
```

Eventos que disparam publicação:

| Evento de origem | Publicação |
| --- | --- |
| `invoice.paid` / `invoice.failed` | Atualiza `vigencia:*`; invalida contexto (TTL inteligente recalculado) |
| Suspensão de contrato | `vigencia:* = BLOQUEADO` |
| Mudança de cargos/atribuições da Service Account | `invalidate:contexto:*` |
| Revogação de chave | `revoke:*` |

A CP **nunca** escreve no caminho de validação de token — apenas publica estado; a interpretação é da borda.

---

## 5. Auditoria de emissão (parceira do AG)

A CP recebe (via stream/fila assíncrona) os eventos de emissão do AG e mantém o ledger append-only (REQ-023):

```text
AUDITORIA_EMISSAO_TOKEN {
  id bigint PK
  client_id string
  key_prefix string          -- nunca o secret
  resultado EMISSAO_OK | RECUSA_STATUS | RECUSA_CREDENCIAL | RECUSA_CONTRATO
  motivo_interno string      -- código não exposto externamente
  ip_origem string
  request_id string
  ocorrido_em datetime
}
```

Alertas: P2 em pico de `RECUSA_CREDENCIAL` por `key_prefix` (> limiar/min); P3 em recusas de status crescentes por tenant (indicador de problema de cobrança percebido pelo integrador).

---

## 6. Endpoints internos consumidos pela borda

| Método | Endpoint | Consumidor | Escopo |
| --- | --- | --- | --- |
| GET | `/internal/v1/licencas/{clientId}/contexto` | SC AG (na emissão, cache miss) | Contexto RBAC + flags + referências de contrato |
| GET | `/internal/v1/tenants/{subdominio}/regras-borda` | SC AG (bootstrap/fallback) | CORS + rate-limit quando Redis indisponível |
| POST | `/internal/v1/segredos-outbound/{provedor}/resolver` | Motores nativos | Valor descriptografado em memória (resposta única, proibido logar) |

Todos protegidos por mTLS + `client_credentials` com escopos mínimos (`sc.internal.read`, etc.).

---

## 7. Critérios de aceite (fase correspondente no roadmap V5)

- [ ] Fase 0: KMS integrado; `SEGREDOS_OUTBOUND` cifrando; segredo inbound nunca persistido em claro (teste de migração + scan).
- [ ] Fase 2: rolling key sem downtime validado com integração piloto; revogação propaga em ≤ 60s.
- [ ] Fase 4: TTL inteligente refletindo `data_vencimento` da fatura; lockout de inadimplência visível na borda em ≤ 60s.
