# bbkr

`bbkr` (bind broker) is a small daemon that runs on each of your BIND DNS servers and
exposes a simple, token-authenticated HTTPS API to manage DNS zones: create and delete
zones, add/change/remove records atomically, dump a zone, toggle DNSSEC, and check host
status — all with an audit trail. It saves you from SSHing in to hand-edit zone files
or run `rndc` / `nsupdate` yourself.

- Full API reference: [`docs/api-reference.md`](docs/api-reference.md)
- Design & security model: [`DESIGN/DESIGN.md`](DESIGN/DESIGN.md)
- 中文文档: [`docs/i18n/README-zh-cn.md`](docs/i18n/README-zh-cn.md)

## Requirements

- A Linux host running **BIND 9.18 or newer** (tested on 9.20) with **systemd**
- **Debian / Ubuntu** for the one-command installer (other distros: manual setup)
- **root** access on that host

## Install

Run this one command on the BIND host. It installs and starts `bbkr` and creates your
first admin token:

```bash
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh | sudo bash
```

Behind a proxy? Append `-s -- --with-proxy` and pass `PROXY=http://host:port`
before `bash` — GitHub downloads and apt then go through it (see
[`docs/install.md`](docs/install.md)).

When it finishes it prints a `deployment complete` box with your **admin token — shown
only once, so copy it right away**:

```
[bbkr-install]  deployment complete
[bbkr-install]    listen : https://127.0.0.1:9477
[bbkr-install]    initial admin token (plaintext shown ONCE — copy it now):
[bbkr-install]      token created: id=admin role=admin zones=[*]
[bbkr-install]      bb_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

`bbkr` is now listening on `https://127.0.0.1:9477`.

## Try it

```bash
# is it alive?
curl -sk https://127.0.0.1:9477/health

# create a zone (replace the token with yours)
TOKEN=bb_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
curl -sk -X POST https://127.0.0.1:9477/rzovr/v1/zones \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"example.com","records":[
        {"name":"ns1","type":"A","rdata":"203.0.113.1"},
        {"name":"ns2","type":"A","rdata":"203.0.113.2"}]}'
```

## More

- [`docs/install.md`](docs/install.md) — manual install steps, host init, first zone
- [`docs/operations.md`](docs/operations.md) — upgrade, token rotation, logs, audit
- [`docs/api-reference.md`](docs/api-reference.md) — the full HTTP API
- [`docs/reverse-proxy.md`](docs/reverse-proxy.md) — running behind nginx / Caddy / Apache
- [`DESIGN/DESIGN.md`](DESIGN/DESIGN.md) — design & security model

## License

[MIT](LICENSE) © 2026 PeregrineK
