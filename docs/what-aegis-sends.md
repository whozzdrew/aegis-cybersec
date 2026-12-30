# What Aegis sends

This page lists every network request Aegis makes, so that the owner of a system or a change board can decide whether to allow it. It is derived from the source of the prober in [`prober/internal`](../prober/internal), version 0.1.0, and applies to an unmodified installation.

## Summary

| Question                | Answer                                                                                           |
| ----------------------- | ------------------------------------------------------------------------------------------------ |
| What is contacted?      | Hosts at or below a domain whose ownership has been proven, minus exclusions                     |
| On which ports?         | 80 and 443, nothing else                                                                         |
| How much?               | At most 5 connections to a host in one scan, and usually 4                                       |
| How fast?               | 2 connections per second for a whole domain by default, evenly spaced. Adjustable from 0.5 to 10 |
| How often?              | Every 24 hours by default (1 hour to 30 days), plus scans that someone starts                    |
| What kind of requests?  | DNS lookups, TLS handshakes, and `GET` for at most two fixed paths                               |
| Can it change anything? | It sends no form data, credentials, cookies or exploit payloads. Only `GET` is used              |
| How is it recognized?   | `User-Agent` starts with `Aegis/`, and `X-Aegis-Scan` carries the scan's ID                      |

## Requests to each host

These happen in order, once per scan. The host is contacted at one address: an IPv4 address if it has one.

| #   | Request                                                                  | When                                                                                      | Read limit |
| --- | ------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------- | ---------- |
| 1   | `GET http://<host>/`                                                     | Always                                                                                    | 64 KiB     |
| 2   | TLS handshake on port 443 offering TLS 1.2 and 1.3, then disconnect      | Always                                                                                    |            |
| 3   | TLS handshake on port 443 offering only TLS 1.0 and 1.1, then disconnect | If 2 succeeded or was answered with an error. Not after a timeout or a refused connection |            |
| 4   | `GET https://<host>/`                                                    | If 2 or 3 succeeded                                                                       | 64 KiB     |
| 5   | `GET https://<host>/.well-known/security.txt`                            | Verified root domain only, if 4 got an answer                                             | 16 KiB     |

Each request uses a new connection, which is closed afterwards. Connecting and answering may take 10 seconds in total. A failed request is not repeated.

**Redirects are recorded and never followed.** Links, scripts, images and other content of a page are never fetched. Handshake 3 can appear in monitoring as a client trying outdated TLS. It is an ordinary connection attempt, and it finds out whether the server still accepts those versions. The handshakes offer every cipher suite the prober implements, including old ones, for the same reason.

A host that resolves only to private, loopback, link-local or otherwise reserved addresses is never connected to. The DNS answer is recorded and nothing else happens.

### Headers

Requests 1, 4 and 5 look like this over HTTP/1.1. Over HTTPS, the server may choose HTTP/2.

```http
GET / HTTP/1.1
Host: www.example.com
User-Agent: Aegis/0.1.0 (authorized attack surface monitoring; https://github.com/aegis-asm/aegis)
Accept: text/html,*/*;q=0.5
X-Aegis-Scan: 3f0c8a52-6c1e-4a7b-9d57-2b8f5f3e9a10
Accept-Encoding: gzip
Connection: close
```

The operator can replace the address in the `User-Agent` with their own contact (`AEGIS_CONTACT`). Handshakes 2 and 3 carry no HTTP headers. The only identifying detail is the source address.

## DNS lookups

The prober asks one recursive resolver, chosen by the operator. It never queries your authoritative name servers directly, although the resolver will ask them when an answer is not in its cache.

| Lookup                                                                            | For                                                                                                         |
| --------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `A`, `AAAA`, `NS`, `MX`, `TXT`, `CAA`                                             | Each host that is checked                                                                                   |
| `TXT` of `_dmarc.<domain>`                                                        | The root domain, if it was verified by DNS                                                                  |
| `TXT` of `_aegis-challenge.<domain>`                                              | The ownership check                                                                                         |
| `A`, `AAAA` of 3 random names, such as `aegis-4be1f09c77d2.<domain>`              | Finding out whether the domain has a wildcard record                                                        |
| `A`, `AAAA` of 73 conventional names, such as `www`, `api`, `staging` and `vpn`   | Discovery. The list is `COMMON_LABELS` in [`apps/server/src/discovery.ts`](../apps/server/src/discovery.ts) |
| `A`, `AAAA` of names found in certificates, or mentioned by hosts already checked | Discovery                                                                                                   |

Lookups are spaced to at most 50 per second for the whole prober. One that gets no usable answer within 4 seconds is asked once more, and a truncated answer is asked for again over TCP. Both show up as receipts of their own.

Discovery applies only to domains verified by DNS. If a domain was verified with a file, only that one host is looked up and contacted.

## Ownership checks

An ownership check runs when someone chooses Verify, and at the start of every scan. It does one of these:

- **DNS:** one `TXT` lookup of `_aegis-challenge.<domain>`.
- **File:** `A` and `AAAA` lookups, then one `GET https://<domain>/.well-known/aegis-verification.txt`. The certificate must be valid, and at most 1 KiB is read.

**This is the only traffic Aegis sends about a domain that has not been verified.** Someone could therefore enter your domain and cause these requests, at most 20 times in 5 minutes from one address. No scan follows unless the challenge is found. Outside a scan, `X-Aegis-Scan` on the file request is `verify-` followed by the ID of the domain entry.

## Rates and budgets

- **Rate.** Connections to one root domain are evenly spaced, not sent in bursts. Every host below the root shares the same allowance, also when several scans or organizations use the same root. The default is 2 per second. Administrators can choose 0.5 to 10, and the prober enforces its own ceiling (`PROBER_MAX_RPS`, default 10) whatever it is asked for.
- **Concurrency.** Up to 4 hosts of a domain are examined at the same time, within that rate. A domain has at most one scan at a time in an organization.
- **Budget.** Each permission the prober receives covers one step and has a fixed number of connections: 5 for one host. The prober refuses anything beyond it.
- **Size.** A scan covers at most 500 hosts by default (`AEGIS_MAX_HOSTS_PER_SCAN`).

As an example, a domain with 100 hosts that all serve HTTP and HTTPS receives 401 connections. At the default rate that takes a little over 3 minutes.

The rate is enforced by one prober process. An operator who runs several probers multiplies it.

## What is stored

| Stored                                                                                                                                                                                                                                                                                                                           | Discarded            |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- |
| DNS records and addresses                                                                                                                                                                                                                                                                                                        |                      |
| TLS version, cipher, and the certificate's names, issuer, dates, key type, signature type and fingerprint                                                                                                                                                                                                                        |                      |
| HTTP status, `Location` header, page title (200 bytes)                                                                                                                                                                                                                                                                           | The rest of the page |
| These headers: `Content-Security-Policy` (and `-Report-Only`), `Content-Type`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Permissions-Policy`, `Referrer-Policy`, `Server`, `Strict-Transport-Security`, `WWW-Authenticate`, `X-AspNet-Version`, `X-Content-Type-Options`, `X-Frame-Options`, `X-Powered-By` | All other headers    |
| Cookie names and their `Secure`, `HttpOnly` and `SameSite` attributes                                                                                                                                                                                                                                                            | **Cookie values**    |
| First `Contact` and the `Expires` field of security.txt                                                                                                                                                                                                                                                                          | The rest of the file |

Observations are kept until the domain is removed from Aegis. Receipts are deleted after 90 days by default.

## Receipts

Each request leaves a receipt with the time, protocol, host, address, port, what was asked, the outcome and the duration. They are listed with each scan in the web app, and:

```sh
aegis scans receipts <scan-id> --all
```

This includes scans that failed or were cancelled: the prober keeps its own record and hands over what it had already sent. The exception is a prober that crashes or becomes unreachable during a scan. Its last requests may then be missing, and the scan shows a warning that says so. Requests made by ownership checks outside a scan are listed separately, at `/domains/{id}/receipts` in the [API](api.md).

To compare with your own logs, search for the scan ID in the `X-Aegis-Scan` header.

## Traffic that does not go to monitored hosts

The worker, not the prober, makes these requests, and they have no receipts:

- **Certificate transparency.** For each scan of a domain verified by DNS, Aegis asks [crt.sh](https://crt.sh) for certificates that name the domain or anything below it. **This discloses the root domain to a third party**, though not what Aegis found. The scan's summary states whether the lookup worked. Turn it off with `AEGIS_CT_ENABLED=false`, or use a different server with `AEGIS_CT_URL`. Without it, Aegis finds fewer hosts.
- **Notifications and reports**, to the webhooks, Slack channels and mail server that the operator has configured.

Aegis has no telemetry and does not check for updates.

## If you want it to stop

**If you use this Aegis installation:** exclude single hosts in the domain's settings, or pause the domain or the whole organization. Scans in progress stop within a few seconds.

**If someone else runs it:**

1. Look for the contact address in the `User-Agent`. They can look up the `X-Aegis-Scan` ID.
2. Remove the `_aegis-challenge` TXT record or the verification file. This withdraws permission, but not at once: a missing proof is tolerated for 72 hours by default, in case of a mistake, and scans continue during that time.
3. To stop it immediately, block the source address. You can also block a `User-Agent` that starts with `Aegis/`, but this does not affect the TLS handshakes.

Anyone can send these headers, so they do not prove that a request came from Aegis. Compare it with the receipts if it matters.
