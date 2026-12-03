"""
cripto.py - Módulo criptográfico da Entrega 1 (Projeto Integrador)

Implementa CIFRAGEM HÍBRIDA usando apenas a biblioteca consolidada
`cryptography` (nenhum algoritmo é implementado "na mão"):

  * RSA-3072 ................ par de chaves do destinatário
  * AES-256-GCM ............. cifra o conteúdo da mensagem (sigilo + integridade)
  * RSA-OAEP (SHA-256) ...... encapsula (cifra) a chave AES com a chave pública

Fluxo:
  remetente:    chave AES aleatória -> AES-GCM cifra a mensagem
                chave pública RSA   -> OAEP cifra a chave AES
  destinatário: chave privada RSA   -> OAEP recupera a chave AES
                chave AES           -> AES-GCM decifra e VERIFICA a tag

Os campos criptográficos são autenticados; metadados seguem esquema fixo validado.
"""

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------------------
# Parâmetros
# ---------------------------------------------------------------------------
TAMANHO_CHAVE_RSA = 3072      # bits (>= 2048 é o mínimo aceitável; 3072 ~ 128 bits de segurança)
EXPOENTE_PUBLICO = 65537      # valor padrão recomendado
TAMANHO_CHAVE_AES = 256       # bits
TAMANHO_NONCE = 12            # bytes (96 bits, tamanho recomendado para GCM)

# Dados autenticados adicionais (AAD): não são cifrados, mas entram no cálculo
# da tag do GCM. Se alguém alterar o contexto, a verificação falha.
VERSAO = 1
ALGORITMOS = "RSA-3072-OAEP-SHA256 + AES-256-GCM"
MAX_MENSAGEM = 1024 * 1024  # 1 MiB, limite local antes da operação criptográfica
CAMPOS = {"versao", "algoritmos", "chave_encapsulada", "nonce", "texto_cifrado"}

AAD_PADRAO = b"PI-Entrega1|v1|Empresa A -> Empresa B"


class ErroDeIntegridade(Exception):
    """Levantada quando o pacote não pode ser decifrado/verificado."""


# ---------------------------------------------------------------------------
# Utilitários de codificação
# ---------------------------------------------------------------------------
def _b64e(dados: bytes) -> str:
    return base64.b64encode(dados).decode("ascii")


def _b64d(texto: str) -> bytes:
    return base64.b64decode(texto.encode("ascii"), validate=True)


def _oaep() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


# ---------------------------------------------------------------------------
# Gestão de chaves
# ---------------------------------------------------------------------------
def gerar_par_chaves():
    """Gera um par de chaves RSA. Retorna (chave_privada, chave_publica)."""
    chave_privada = rsa.generate_private_key(
        public_exponent=EXPOENTE_PUBLICO,
        key_size=TAMANHO_CHAVE_RSA,
    )
    return chave_privada, chave_privada.public_key()


def serializar_chave_publica(chave_publica) -> bytes:
    """Exporta a chave pública em PEM (formato SubjectPublicKeyInfo). Pode ser divulgada."""
    return chave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def carregar_chave_publica(pem: bytes):
    """Importa uma chave pública a partir de PEM."""
    return serialization.load_pem_public_key(pem)


def serializar_chave_privada(chave_privada, senha: bytes | None = None) -> bytes:
    """Exporta PKCS#8 cifrado. Senha deve vir de entrada protegida ou cofre.

    Não existe caminho de exportação sem criptografia. A senha não é salva.
    O mínimo de 16 bytes é uma política local, não garantia de entropia.
    """
    if not isinstance(senha, bytes) or len(senha) < 16:
        raise ValueError("Exportação exige senha em bytes com pelo menos 16 bytes.")
    return chave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(senha),
    )


def carregar_chave_privada(pem: bytes, senha: bytes | None = None):
    """Importa uma chave privada a partir de PEM."""
    return serialization.load_pem_private_key(pem, password=senha)


# ---------------------------------------------------------------------------
# Cifragem híbrida
# ---------------------------------------------------------------------------
def cifrar_hibrido(mensagem: bytes, chave_publica, aad: bytes = AAD_PADRAO) -> dict:
    """
    Cifra `mensagem` para o dono da `chave_publica`.

    Retorna um "pacote" (dict com strings base64) pronto para ser enviado:
      - chave_encapsulada: chave AES cifrada com RSA-OAEP
      - nonce:             número único usado no AES-GCM
      - texto_cifrado:     mensagem cifrada + tag de autenticação (16 bytes no final)
    """
    if not isinstance(mensagem, bytes) or len(mensagem) > MAX_MENSAGEM:
        raise ValueError("Mensagem deve ser bytes com no máximo 1 MiB.")
    if not isinstance(chave_publica, rsa.RSAPublicKey) or chave_publica.key_size != TAMANHO_CHAVE_RSA:
        raise ValueError("A aplicação exige chave pública RSA de 3072 bits.")
    # 1) chave simétrica de uso único (gerada pelo CSPRNG do sistema)
    chave_aes = AESGCM.generate_key(bit_length=TAMANHO_CHAVE_AES)

    # 2) nonce aleatório; NUNCA reutilizar com a mesma chave
    nonce = os.urandom(TAMANHO_NONCE)

    # 3) AES-GCM cifra o conteúdo e gera a tag de integridade
    texto_cifrado = AESGCM(chave_aes).encrypt(nonce, mensagem, aad)

    # 4) RSA-OAEP encapsula a chave AES com a chave pública do destinatário
    chave_encapsulada = chave_publica.encrypt(chave_aes, _oaep())

    return {
        "versao": VERSAO,
        "algoritmos": ALGORITMOS,
        "chave_encapsulada": _b64e(chave_encapsulada),
        "nonce": _b64e(nonce),
        "texto_cifrado": _b64e(texto_cifrado),
    }


def _validar_pacote(pacote: dict) -> tuple[bytes, bytes, bytes]:
    """Valida tipos, esquema e limites antes de Base64/RSA/AES.

    Não negocia algoritmos a partir de entrada externa. Campos extras ou
    versões diferentes exigem evolução explícita do protocolo.
    """
    if type(pacote) is not dict or set(pacote) != CAMPOS:
        raise ValueError("Esquema inválido")
    if type(pacote["versao"]) is not int or pacote["versao"] != VERSAO:
        raise ValueError("Versão inválida")
    if type(pacote["algoritmos"]) is not str or pacote["algoritmos"] != ALGORITMOS:
        raise ValueError("Algoritmos inválidos")
    limites = {"chave_encapsulada": 512, "nonce": 16,
               "texto_cifrado": 4 * ((MAX_MENSAGEM + 16 + 2) // 3)}
    for campo, limite in limites.items():
        valor = pacote[campo]
        if type(valor) is not str or len(valor) > limite:
            raise ValueError("Campo inválido")
    chave = _b64d(pacote["chave_encapsulada"])
    nonce = _b64d(pacote["nonce"])
    texto = _b64d(pacote["texto_cifrado"])
    if len(chave) != TAMANHO_CHAVE_RSA // 8 or len(nonce) != TAMANHO_NONCE:
        raise ValueError("Tamanho inválido")
    if not 16 <= len(texto) <= MAX_MENSAGEM + 16:
        raise ValueError("Tamanho inválido")
    return chave, nonce, texto


def decifrar_hibrido(pacote: dict, chave_privada, aad: bytes = AAD_PADRAO) -> bytes:
    """Decifra somente pacotes válidos; rejeita com erro público genérico.

    Garante integridade do conteúdo, sem autenticar a identidade do remetente.
    """
    try:
        chave_encapsulada, nonce, texto_cifrado = _validar_pacote(pacote)
        chave_aes = chave_privada.decrypt(chave_encapsulada, _oaep())
        return AESGCM(chave_aes).decrypt(nonce, texto_cifrado, aad)
    except (InvalidTag, ValueError, KeyError, TypeError, UnicodeError):
        raise ErroDeIntegridade("Pacote inválido ou falha de integridade.") from None
