# Simulador CLIF — API de dados compartilhados

Servidor Node (sem framework) que guarda no Postgres os cadastros, tarifas, cenários e propostas do simulador
publicado em https://simulador-clif.onrender.com, com login por e-mail e senha e perfis de acesso.

## Variáveis de ambiente
| Variável | Para quê |
|---|---|
| `DATABASE_URL` | Conexão do Postgres (URL interna do Render). Obrigatória. |
| `DB_SCHEMA` | Schema usado (padrão `clif`). As tabelas ficam separadas das de outros sistemas no mesmo banco. |
| `SETUP_CODE` | Código de uso único para criar o primeiro administrador (mínimo 12 caracteres). Depois disso não tem efeito. |
| `ALLOWED_ORIGINS` | Endereços do site autorizados a chamar a API (separados por vírgula). |
| `DB_SSL` | `true` se a conexão exigir SSL (URL externa). |

## Segurança
- Senhas com scrypt e sal; sessões com token aleatório guardado só como hash (expiram em 30 dias sem uso).
- Permissões verificadas no servidor por tipo de registro: administrador grava tudo; comercial e aprovador gravam
  cenários, histórico/propostas e auditoria; somente leitura não grava.
- Bloqueio de 15 min após 5 senhas erradas; limite de tentativas por IP; CORS só para as origens autorizadas.
- Migrações versionadas que só criam o que falta; nunca apagam dados. Toda gravação fica em `change_log`.

## Endpoints
`GET /api/health` · `GET|POST /api/setup` · `POST /api/login` · `POST /api/logout` · `GET /api/me` ·
`POST /api/me/password` · `GET|POST /api/users` · `PATCH /api/users/:id` · `POST /api/sync` · `GET /api/changes`
