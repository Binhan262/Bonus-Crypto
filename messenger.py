###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# Please implement the functions below according to the assignment spec
###############################################################################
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
    gov_encryption_data_str
)


class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        # Feel free to store data as needed in the objects below
        # and modify their structure as you see fit.
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # data for each active connection
        self.certs = {}  # certificates of other users




    def generate_certificate(self, username: str) -> dict:
        """
        Generate a certificate to be stored with the certificate authority.
        The certificate must contain the field "username".


        Inputs:
            username: str


        Returns:
            certificate: dict
        """
        key_pair = generate_eg()
        self.private_key = key_pair["private"]
        certificate = {
            "username": username,
            "public_key": key_pair["public"]
        }
        return certificate




    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """
        Receive and store another user's certificate.


        Inputs:
            certificate: dict
            signature: bytes


        Returns:
            None
        """
        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")

        self.certs[certificate["username"]] = certificate




    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.


        Inputs:
            name: str
            plaintext: str


        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        if name not in self.certs:
            raise ValueError("Certificate not found!")

        state = self.conns.get(name)
        if state is None:
            peer_public_key = self.certs[name]["public_key"]
            root_key = compute_dh(self.private_key, peer_public_key)
            dh_pair = generate_eg()
            root_key, sending_chain_key = hkdf(
                compute_dh(dh_pair["private"], peer_public_key), root_key, "root"
            )
            state = {
                "root_key": root_key,
                "dh_self_private": dh_pair["private"],
                "dh_self_public": dh_pair["public"],
                "dh_remote": peer_public_key,
                "sending_chain_key": sending_chain_key,
                "receiving_chain_key": None,
                "PN": 0,
                "Ns": 0,
                "Nr": 0,
            }

        if state["sending_chain_key"] is None:
            raise ValueError("Sending chain is not initialized!")

        old_chain_key = state["sending_chain_key"]
        next_chain_key = hmac_to_hmac_key(old_chain_key, "1")
        message_key = hmac_to_aes_key(old_chain_key, "2")

        gov_pair = generate_eg()
        gov_shared_key = compute_dh(gov_pair["private"], self.gov_public_key)
        gov_aes_key = hmac_to_aes_key(gov_shared_key, gov_encryption_data_str)
        iv_gov = gen_random_salt()
        c_gov = encrypt_with_gcm(gov_aes_key, message_key, iv_gov)
        receiver_iv = gen_random_salt()

        header = {
            "dh": state["dh_self_public"],
            "pn": state["PN"],
            "n": state["Ns"],
            "receiver_iv": receiver_iv,
            "v_gov": gov_pair["public"],
            "c_gov": c_gov,
            "iv_gov": iv_gov,
        }
        ciphertext = encrypt_with_gcm(message_key, plaintext, receiver_iv, str(header))

        state["sending_chain_key"] = next_chain_key
        state["Ns"] += 1
        self.conns[name] = state
        return header, ciphertext




    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.


        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))


        Returns:
            plaintext: str
        """
        if name not in self.certs:
            raise ValueError("Certificate not found!")

        header, ciphertext = message
        required_fields = ("dh", "pn", "n", "receiver_iv", "v_gov", "c_gov", "iv_gov")
        if any(field not in header for field in required_fields):
            raise ValueError("Invalid message header!")

        state = self.conns.get(name)
        if state is None:
            state = {
                "root_key": compute_dh(self.private_key, self.certs[name]["public_key"]),
                "dh_self_private": self.private_key,
                "dh_self_public": None,
                "dh_remote": None,
                "sending_chain_key": None,
                "receiving_chain_key": None,
                "PN": 0,
                "Ns": 0,
                "Nr": 0,
            }

        state = state.copy()
        if header["dh"] != state["dh_remote"]:
            if header["pn"] != state["Nr"]:
                raise ValueError("Messages were dropped or received out of order!")

            root_key, receiving_chain_key = hkdf(
                compute_dh(state["dh_self_private"], header["dh"]),
                state["root_key"],
                "root",
            )
            dh_pair = generate_eg()
            root_key, sending_chain_key = hkdf(
                compute_dh(dh_pair["private"], header["dh"]), root_key, "root"
            )

            state.update({
                "root_key": root_key,
                "dh_self_private": dh_pair["private"],
                "dh_self_public": dh_pair["public"],
                "dh_remote": header["dh"],
                "sending_chain_key": sending_chain_key,
                "receiving_chain_key": receiving_chain_key,
                "PN": state["Ns"],
                "Ns": 0,
                "Nr": 0,
            })

        if header["n"] != state["Nr"]:
            raise ValueError("Messages were dropped or received out of order!")
        if state["receiving_chain_key"] is None:
            raise ValueError("Receiving chain is not initialized!")

        old_chain_key = state["receiving_chain_key"]
        next_chain_key = hmac_to_hmac_key(old_chain_key, "1")
        message_key = hmac_to_aes_key(old_chain_key, "2")
        plaintext = decrypt_with_gcm(message_key, ciphertext, header["receiver_iv"], str(header))

        state["receiving_chain_key"] = next_chain_key
        state["Nr"] += 1
        self.conns[name] = state
        return plaintext
