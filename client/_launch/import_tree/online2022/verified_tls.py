"""Verified TLS for a private endpoint, optionally without the SNI extension.

SNI compatibility never disables CA-chain validation. In this explicit mode
the exact expected DNS/IP SAN is checked before returning the socket to any
caller that can send a credential. Wildcards and subject-CN fallback are not
accepted by the private-server compatibility mode.
"""
import ipaddress
import ssl


def exact_subject_alt_name(certificate, expected):
    if type(expected) is not str or not expected or "\x00" in expected:
        return False
    try:
        address = ipaddress.ip_address(expected)
        for kind, value in certificate.get("subjectAltName", ()):
            if kind != "IP Address":
                continue
            try:
                if ipaddress.ip_address(value) == address:
                    return True
            except ValueError:
                continue
        return False
    except ValueError:
        try:
            name = expected.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False
        return any(
            kind == "DNS" and type(value) is str and value.lower() == name
            for kind, value in certificate.get("subjectAltName", ())
        )


class _VerifiedWithoutSNI:
    def __init__(self, context):
        self._context = context

    def wrap_socket(self, raw, *, server_hostname):
        if self._context.verify_mode != ssl.CERT_REQUIRED:
            raise ssl.SSLCertVerificationError(1, "Server certificate verification is required")
        connection = self._context.wrap_socket(raw, server_hostname=None)
        try:
            if not exact_subject_alt_name(connection.getpeercert(), server_hostname):
                raise ssl.SSLCertVerificationError(1, "Server identity verification failed")
            return connection
        except BaseException:
            connection.close()
            raise


def create_verified_context(cafile, *, sni_enabled=True):
    if type(sni_enabled) is not bool:
        raise ValueError("Invalid SNI configuration")
    context = ssl.create_default_context(cafile=str(cafile))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    if sni_enabled:
        context.check_hostname = True
        return context
    context.check_hostname = False
    return _VerifiedWithoutSNI(context)
