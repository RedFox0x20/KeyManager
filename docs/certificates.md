# Certificates

## Your own authority

For servers and devices that you control. Every device must trust the certificate of the
authority once.

    keymanager cert authority create home
    keymanager cert issue web --issuer home --for www.example.org
    keymanager cert export web > web.pem               # with the authorities above it
    keymanager cert list
    keymanager cert revoke web --reason superseded
    keymanager cert crl home > home.crl                # list of revoked certificates

Keys use ML-DSA-65, which is post-quantum. Browsers and older programs do not accept such
certificates yet; choose `--algorithm ecdsa-p256` for them, also for the authority.

## Requests

    keymanager cert request shop --for shop.example.org > shop.csr
    keymanager cert import shop answer.pem             # the answer of the other authority
    keymanager cert sign-request other.csr --name other --issuer home > other.pem

## Certificates that browsers trust

    keymanager cert acme issue site --for www.example.org --agree-terms
    keymanager cert acme issue site --for www.example.org --agree-terms --production
    keymanager cert acme renew

Without `--production`, the order goes to the test server of Let's Encrypt, because the real
one has strict limits. **These certificates are classical:** public authorities offer no
post-quantum ones yet.

The program does not renew certificates in the background. Run `renew` from a daily timer; it
does something only when less than a third of the lifetime is left. The key must have no
passphrase for that.

## Look at certificates

    keymanager cert inspect web.pem
    keymanager cert verify web.pem --for www.example.org --usage server
    keymanager tls check www.example.org
    keymanager tls check mail.example.org:587 --starttls smtp

### Whom the program trusts

- **Authorities that you made**, which are those whose private key is here.
- **Authorities that this system trusts**, as browsers and other programs do. The result says
  *trusted by this system* then. To turn this off, use *Settings*, or `trust_system` in the
  [settings file](customising.md#the-settings-file).
- **Authorities that you chose to trust.** One that you only imported is not trusted until you
  say so. Compare its fingerprint with one from a source that you trust first:

    keymanager cert import partner partner-root.pem
    keymanager cert trust partner                      # shows the fingerprint and asks
    keymanager cert trusted                            # everything that you chose to trust
    keymanager cert trusted --system                   # those of this system
    keymanager cert distrust partner                   # also works for those of the system

In the window, open the certificate in the list and choose *Trust it* or *Stop trusting it*. The
same choice counts for the signers of messages and files, and for time servers. Earlier versions
trusted every imported root; those now need this step too. `--ca FILE` trusts a root for one check
only.

Signatures with SHA-1, or by RSA keys below 2048 bits, are refused, because others can forge
them. `--allow-sha1` and `--allow-short-rsa` accept them for one check. An old signature can
need both. RSA keys below 1024 bits and MD5 are never accepted, and neither option counts for
revocation lists or `tls check`.

`tls check` connects to that server only. It shows the certificates, how long they last, and
whether the key exchange is post-quantum. If it finds a problem, it ends with 3.

## S/MIME

Signs and encrypts files with certificates, as many mail programs do.

    keymanager cert issue me --issuer home --for me@example.org --usage email
    keymanager smime sign report.pdf --certificate me           # writes report.pdf.p7s
    keymanager smime verify report.pdf.p7s
    keymanager smime encrypt report.pdf -r recipient.pem        # writes report.pdf.p7m
    keymanager smime decrypt report.pdf.p7m
    keymanager smime export me -o me.p12                        # for other programs
    keymanager smime import me.p12 --name copy

Encryption needs a recipient whose certificate can receive it: RSA, ECDSA or ML-KEM. The usual
keys of `cert issue` only sign, so to receive files, issue another certificate with
`--algorithm ml-kem-768` or `ecdsa-p256`. Encryption is post-quantum only with ML-KEM, which few
programs know. Old messages with 3DES, or for
an RSA key of 1024 to 2047 bits, can still be opened, with a warning. Such a key can be imported,
but it signs and encrypts nothing new. If nobody you trust vouches for a
recipient's certificate, the command line says so when it encrypts, and the window as soon as you
choose the recipient. `keymanager cert trust FILE` accepts signers of another authority;
`keymanager smime trust FILE` does the same.

## Timestamps

    keymanager timestamp get report.pdf --server http://timestamp.digicert.com
    keymanager timestamp verify report.pdf.tsr

This proves that a file existed at a time. The server receives only a hash. No public server
signs in a post-quantum way yet.
