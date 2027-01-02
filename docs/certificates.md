# Certificates

## Your own authority

For servers and devices that you control. Every device must trust the certificate of the
authority once.

    keymanager cert authority generate home
    keymanager cert issue web --issuer home --for www.example.org
    keymanager cert export web --output web.pem        # with the authorities above it
    keymanager cert list
    keymanager cert revoke web --reason superseded
    keymanager cert crl home --output home.crl         # list of revoked certificates

Keys use ML-DSA-65, which is post-quantum. Browsers and older programs do not accept such
certificates yet; choose `--algorithm ecdsa-p384` for them, also for the authority.

`cert export` never prints a private key unless you add `--secret`. `cert passwd web` changes the
password of the key. In the window, *Change password* is in the details of a certificate.

### Renew a certificate

    keymanager cert issue web --replace

This makes a new key and a new certificate with the same names, purposes and authority. A
certificate for mail opens old messages too, so the old one is kept as `NAME-old`. Install the
new files where the old ones were in use.

In the window, *Renew* does the same. For a certificate of a public authority, it starts a new order.

### Revoke a certificate

`cert revoke` only writes the certificate into the list of your authority. Others learn about it
from the file that `cert crl` prints, so give them the new list each time. They need a fresh one
before it runs out, which is after 30 days unless you choose `--list-days`.

In the window, *Revoke* is at the entry of the certificate. If you deleted it and somebody else still
has the file, choose *Inspect* and revoke it there. Afterwards, export the new list of the authority.

## Requests

    keymanager cert request shop --for shop.example.org > shop.csr
    keymanager cert import shop answer.pem             # the answer of the other authority
    keymanager cert sign-request other other.csr --issuer home > other.pem

## Certificates that browsers trust

    keymanager cert acme issue site --for www.example.org --agree-terms
    keymanager cert acme issue site --for www.example.org --agree-terms --production
    keymanager cert acme renew

Without `--production`, the order goes to the test server of Let's Encrypt, because the real
one has strict limits. **These certificates are classical:** public authorities offer no
post-quantum ones yet. The key uses P-384, because P-256 [has to be replaced
sooner](security.md). If a program needs P-256, add `--algorithm ecdsa-p256`. A renewal keeps the
algorithm of the order.

The authority checks that the name is yours. Choose how you prove it:

| Option | What happens |
|---|---|
| none | the program answers on port 80 of this computer itself, for a moment. `--http-port` and `--http-address` change where |
| `--webroot DIRECTORY` | it puts a file into the folder of your web server |
| `--dns` | it shows a DNS record, and you create it. Needed for names such as `*.example.org` |
| `--dns-hook PROGRAM` | your program creates the record. It is called with `add` or `remove`, the name and the value |

`--server URL` chooses another authority, and `--server-root FILE` a root certificate for the
connection to it.

A server that does not answer within a minute, a step that takes longer than 3 minutes, or a hook
that takes longer than 10 minutes ends the attempt. If the connection breaks, run the same command
again: it goes on with the order. If the server has lost your account, the program creates a new one.
In the window, *Cancel* ends an order, and what was published for it is removed again. A hook that is
running ends first.

The program does not renew certificates in the background. Run `renew` from a daily timer; it
does something only when less than a third of the lifetime is left, or with `--early`. The key must
have no password for that, so create it with `--no-passphrase`. An order that is damaged is
reported.

## Look at certificates

    keymanager cert inspect web.pem
    keymanager cert verify web.pem --for www.example.org --usage server
    keymanager tls check www.example.org
    keymanager tls check mail.example.org:587 --starttls smtp

`cert verify` ends with 0 if everything is right, with 3 if something is wrong, and with 4 if only
the authority is not known here.

`--ca FILE` and `--crl FILE` add an authority or a list of revoked certificates for one check. In the
window, choose *Inspect*, and then *More to check with*.

### Whom the program trusts

- **Authorities that you made**, which are those whose private key is here.
- **Authorities that this system trusts**, as browsers and other programs do. The result says
  *trusted by this system* then. To turn this off, use *Settings*, or `trust_system` in the
  [settings file](customising.md#the-settings-file).
- **Authorities that you chose to trust.** One that you only imported is not trusted until you
  say so.

Compare the fingerprint of an authority with one from a source that you trust, before you accept it:

    keymanager cert import partner partner-root.pem
    keymanager cert trust partner                      # shows the fingerprint and asks
    keymanager cert trusted                            # everything that you chose to trust
    keymanager cert trusted --system                   # those of this system
    keymanager cert distrust partner                   # also works for those of the system

In the window, open the certificate in the list and choose *Trust it* or *Stop trusting it*. The
same choice counts for the signers of messages and files, for time servers, and for `tls check`.
Earlier versions trusted every imported root; those now need this step too.

For one check only, `--ca FILE` trusts a root in addition. `tls check --trust-only FILE` trusts
nothing but that root.

Signatures with SHA-1, or by RSA keys below 2048 bits, are refused, because others can forge
them. `--allow-sha1` and `--allow-short-rsa` accept them for one check. An old signature can
need both. RSA keys below 1024 bits and MD5 are never accepted, and neither option counts for
revocation lists or `tls check`.

`tls check` connects to that server only. It shows the certificates, how long they last, and
whether the key exchange is post-quantum. If it finds a problem, it ends with 3. With `--crl FILE`,
it also looks into a list of revoked certificates.

## S/MIME

Signs and encrypts files with certificates, as many mail programs do.

    keymanager cert issue me --issuer home --for me@example.org --usage email
    keymanager smime sign report.pdf --certificate me           # writes report.pdf.p7s
    keymanager smime verify report.pdf.p7s
    keymanager smime encrypt report.pdf -r recipient.pem        # writes report.pdf.p7m
    keymanager smime decrypt report.pdf.p7m
    keymanager smime export me -o me.p12                        # for other programs
    keymanager smime import copy me.p12

`report.pdf.p7s` contains the file. If `report.pdf` lies beside it, `smime verify` compares the two,
and ends with 3 if they differ. A message with more than 32 signatures is refused.

`smime verify` and `smime decrypt` take `--ca` and `--crl` too, and the page *S/MIME* has the fields under
*More to check with*. The window shows what is in a message: save it to a file, or press *Clear* when
you have read it.

Encryption needs a recipient whose certificate can receive it: RSA, ECDSA or ML-KEM. The usual
keys of `cert issue` only sign, so to receive files, issue another certificate with
`--algorithm ml-kem-768` or `ecdsa-p384`. Encryption is post-quantum only with ML-KEM, which few
programs know.

Old messages with 3DES, or for an RSA key of 1024 to 2047 bits, can still be opened, with a
warning. Such a key can be imported, but it signs and encrypts nothing new.

If nobody you trust vouches for a recipient's certificate, the command line says so when it
encrypts, and the window as soon as you choose the recipient. `keymanager cert trust FILE` accepts
signers of another authority.

## Timestamps

    keymanager timestamp get report.pdf --server http://timestamp.digicert.com
    keymanager timestamp verify report.pdf.tsr

This proves that a file existed at a time. The server receives only a hash. No public server
signs in a post-quantum way yet.
