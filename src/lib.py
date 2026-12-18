
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str,
)


class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}
        self.certs = {}
        self.username = None
        self.dh_pair = None

    def generate_certificate(self, username: str) -> dict:
        self.username = username
        self.dh_pair = generate_eg()

        return {
            "username": username,
            "public_key": self.dh_pair["public"]
        }

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        if not verify_with_ecdsa(
            self.ca_public_key, str(certificate), signature
        ):
            raise ValueError("Invalid certificate signature")

        if "username" not in certificate or "public_key" not in certificate:
            raise ValueError("Invalid certificate")

        self.certs[certificate["username"]] = certificate.copy()

    def _initialize_connection(self, name: str):
        if name not in self.certs:
            raise ValueError("Certificate not found")

        if self.username is None or self.dh_pair is None:
            raise ValueError("Generate your certificate first")

        peer_public = self.certs[name]["public_key"]
        shared_secret = compute_dh(self.dh_pair["private"], peer_public)

        root_key, chain_key = hkdf(
            shared_secret,
            b"CS255-INITIAL-RATCHET",
            "double-ratchet"
        )

        if self.username < name:
            send_chain = chain_key
            recv_root, recv_chain = hkdf(
                shared_secret,
                b"CS255-INITIAL-RATCHET",
                "double-ratchet-reverse"
            )
        else:
            recv_chain = chain_key
            recv_root, send_chain = hkdf(
                shared_secret,
                b"CS255-INITIAL-RATCHET",
                "double-ratchet-reverse"
            )

        self.conns[name] = {
            "root_key": root_key,
            "send_chain": send_chain,
            "recv_chain": recv_chain,
            "dh_pair": self.dh_pair.copy(),
            "remote_public": peer_public,
            "send_count": 0,
            "recv_count": 0
        }

        return self.conns[name]

    def _ratchet(self, conn: dict, remote_public: bytes):
        shared_secret = compute_dh(
            conn["dh_pair"]["private"],
            remote_public
        )

        new_root, recv_chain = hkdf(
            shared_secret,
            conn["root_key"],
            "double-ratchet"
        )

        conn["root_key"] = new_root
        conn["recv_chain"] = recv_chain
        conn["remote_public"] = remote_public
        conn["recv_count"] = 0

        conn["dh_pair"] = generate_eg()

        shared_secret = compute_dh(
            conn["dh_pair"]["private"],
            remote_public
        )

        new_root, send_chain = hkdf(
            shared_secret,
            conn["root_key"],
            "double-ratchet"
        )

        conn["root_key"] = new_root
        conn["send_chain"] = send_chain
        conn["send_count"] = 0

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        conn = self.conns.get(name) or self._initialize_connection(name)

        message_key = hmac_to_aes_key(
            conn["send_chain"], "message"
        )

        next_chain = hmac_to_hmac_key(
            conn["send_chain"], "chain"
        )

        gov_pair = generate_eg()

        gov_shared = compute_dh(
            gov_pair["private"],
            self.gov_public_key
        )

        gov_key = hmac_to_aes_key(
            gov_shared,
            gov_encryption_data_str
        )

        iv_gov = gen_random_salt()

        c_gov = encrypt_with_gcm(
            gov_key,
            message_key,
            iv_gov
        )

        receiver_iv = gen_random_salt()

        header = {
            "ratchet_public_key": conn["dh_pair"]["public"],
            "receiver_iv": receiver_iv,
            "v_gov": gov_pair["public"],
            "c_gov": c_gov,
            "iv_gov": iv_gov
        }

        ciphertext = encrypt_with_gcm(
            message_key,
            plaintext,
            receiver_iv,
            str(header)
        )

        conn["send_chain"] = next_chain
        conn["send_count"] += 1

        return header, ciphertext

    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        header, ciphertext = message

        conn = self.conns.get(name) or self._initialize_connection(name)

        required_fields = {
            "ratchet_public_key",
            "receiver_iv",
            "v_gov",
            "c_gov",
            "iv_gov"
        }

        if not required_fields.issubset(header):
            raise ValueError("Invalid message header")

        remote_public = header["ratchet_public_key"]

        if remote_public != conn["remote_public"]:
            self._ratchet(conn, remote_public)

        message_key = hmac_to_aes_key(
            conn["recv_chain"], "message"
        )

        plaintext = decrypt_with_gcm(
            message_key,
            ciphertext,
            header["receiver_iv"],
            str(header)
        )

        conn["recv_chain"] = hmac_to_hmac_key(
            conn["recv_chain"], "chain"
        )

        conn["recv_count"] += 1

        return plaintext
