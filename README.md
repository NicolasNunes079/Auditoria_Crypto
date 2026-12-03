# Mensage_Crypto — versão auditada (entrega 4)

Simulação local: RSA-3072-OAEP-SHA256 + AES-256-GCM via cryptography.

Instale `python -m pip install -r requirements.txt` e execute `python main.py`.
Para apresentação com texto fictício visível: `python main.py --demonstracao`.
Cenário 1: mensagem íntegra; cenário 2: adulteração e descarte.

Correções: exportação privada somente cifrada e com senha; validação de esquema,
tipos, versão, algoritmos, Base64 e limite de 1 MiB; erro genérico; conteúdo oculto
por padrão. Requer terminal com suporte a getpass no modo padrão.

Exportação exige senha em bytes com pelo menos 16 bytes. Em operação, obtenha-a
de entrada oculta/cofre, sem gravar no código. Não há senha de operação embutida.
O comprimento mínimo é política local e não prova força da senha.

O protocolo aceita somente RSA-3072 e metadados fixos, rejeitando campos extras.
Não há negociação de algoritmo, assinatura, PKI ou proteção contra replay.
Consulte ../README.md para testes, auditoria, evidências e limites.
