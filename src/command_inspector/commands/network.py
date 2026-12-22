"""Network programs: ``curl``, ``wget``, ``scp``, ``rsync`` and the sinks
``nc``/``ncat``/``netcat``/``socat``. v1's contract, as effects.

Each destination is one effect on a :class:`NetworkTarget`: ``RECEIVE``,
or ``SEND`` when local data goes with it. The rules judge it:

* ``network.download``: the response is saved to a file (``curl -o``,
  ``wget``, ``scp host:f .``);
* ``network.upload``: local data not written in the command is sent (files:
  ``curl -T f``, ``-d @f``, ``scp f host:``; input whose content is unknown:
  ``cat f | nc host 1``, ``-d "$BODY"``);
* ``network.request``: neither (``curl URL``, ``curl -d 'a=1' URL``);
* ``credentials.send``: a secret goes with it: an option that carries one
  (``-u``, ``--oauth2-bearer``, ``--password``), a credential header, a
  password in the URL, a credential file, or text the policy's
  ``credentials.patterns`` find.

A destination in the policy's ``network.whitelisted`` (loopback) is none of
these. The files a program reads, writes or deletes are file effects as
usual, and a secret written in the command is also ``credentials.exposed``.
What a program receives is unknown text: ``curl URL | bash`` runs code that
cannot be read (``execution.code-unavailable``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.effects import Action, Effect, Reach
from ..core.network import Endpoint, drop, marked, remote, split_once, url
from ..core.state import Status
from ..core.targets import CredentialTarget, NetworkTarget, UnknownReason, UnknownTarget, without_secrets
from ..core.text import Arg, Opaque, Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .base import CodeRun, CommandResult, Invocation, argv_run, broken, information, unmodeled_options
from .cat import read_target
from .options import OptionSpec, Parsed, parse


# Shared ---------------------------------------------------------------------------------------

@dataclass
class _Request:
    """What one command sends and how, before it becomes effects."""
    sent: list[str] = field(default_factory=list)
    credentials: list[str] = field(default_factory=list)
    visible: list[str] = field(default_factory=list)     # where a secret is written in the command
    maybe_credentials: list[str] = field(default_factory=list)   # a folder sent that may hold credential files

    def literal(self, call: Invocation, text: Text, where: str, *, unknown_is_upload: bool = True) -> None:
        """Data written in the command: a secret in it is sent (and
        visible); an unknown part may be local data (v1: an upload)."""
        if call.paths.secret(text) or call.paths.holds_secret(Value.of(text)):  # type: ignore[attr-defined]
            self.credentials.append(f"a secret in {where}")
            if call.paths.written_secret(text):              # type: ignore[attr-defined]
                self.visible.append(where)
        if unknown_is_upload and text.known is None:
            self.sent.append(f"{where} ({text.describe()})")

    def file(self, call: Invocation, text: Text, result: CommandResult, where: str, *,
             recursive: bool = False, filtered: bool = False) -> None:
        """A local file sent: read it, and judge whether it holds a secret."""
        if text.known in ("-",):
            self.stdin(call, where)
            return
        content, _ = read_target(call, text, result)
        if recursive:
            result.effects[-1] = Effect(Action.READ, result.effects[-1].target, recursive=True)
        target = result.effects[-1].target
        self.sent.append(text.describe())
        if call.paths.credential_file(target, recursive=recursive):  # type: ignore[attr-defined]
            self.credentials.append(f"the credential file {text.describe()}")
        elif recursive:
            # A folder: the credential files in it go too (scp -r . sends ./.env).
            found, complete = call.paths.credentials_below(target)  # type: ignore[attr-defined]
            if found:
                more = f" (and {len(found) - 1} more)" if len(found) > 1 else ""
                # Filters (rsync --exclude) are not modeled: they may leave the file out.
                (self.maybe_credentials if filtered else self.credentials).append(
                    f"the credential file {found[0]}{more}")
            elif not complete:
                self.maybe_credentials.append(f"credential files {text.describe()} may hold")
        elif call.paths.holds_secret(content) or call.paths.file_holds_secret(target):  # type: ignore[attr-defined]
            # A secret in its content, or what this command put there (cp .env b; curl -d @b).
            self.credentials.append(f"a secret in {text.describe()}")

    def stdin(self, call: Invocation, where: str = "standard input") -> None:
        """The program's input, when it comes from a pipe or a redirection:
        local data, even when its content is known (it may be a file's)."""
        if not call.piped:
            return
        self.sent.append(where)
        known = call.stdin.single.known if call.stdin.single is not None else None
        if known is not None and call.paths.secret(known) or call.paths.holds_secret(call.stdin):  # type: ignore[attr-defined]
            # Even through base64 or sha256sum: what came from a secret may still be one.
            self.credentials.append(f"a secret in {where}")

    def effects(self, call: Invocation, destination: Text, endpoint: Endpoint, *, saved: bool = False,
                listening: bool = False, reach: Reach = Reach.CERTAIN, counted: bool = True) -> list[Effect]:
        credentials = list(self.credentials)
        visible = list(self.visible)
        if endpoint.password is not None:
            credentials.append("the password in the destination")
            if endpoint.password == "visible":
                visible.append("the destination")
        if call.paths.secret(destination):                    # type: ignore[attr-defined]
            credentials.append("a secret in the destination")
            visible.append("the destination")
        whitelisted = call.paths.whitelisted(endpoint.host, endpoint.url)  # type: ignore[attr-defined]
        redacted = endpoint.password is not None or "the destination" in visible
        target = NetworkTarget(call.name, destination, endpoint.host, saved, tuple(dict.fromkeys(self.sent)),
                               tuple(dict.fromkeys(credentials)), whitelisted, listening, redacted, counted)
        effects = [Effect(Action.SEND if self.sent else Action.RECEIVE, target, reach=reach)]
        if self.maybe_credentials and not credentials:
            # Only credentials.send, possible: what the folder holds is not known.
            maybe = NetworkTarget(call.name, destination, endpoint.host, saved, (),
                                  tuple(dict.fromkeys(self.maybe_credentials)), whitelisted, listening, redacted,
                                  counted=False)
            effects.append(Effect(Action.SEND, maybe, reach=Reach.POSSIBLE))
        if visible:
            effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
        return effects


def code_request(call: Invocation, destination: Text, body: Text | None = None, *,
                 files: tuple[str, ...] = (), reach: Reach = Reach.CERTAIN,
                 headers: tuple[tuple[Text, Text], ...] = ()) -> list[Effect]:
    """A request Python or JavaScript code makes (requests.get, fetch):
    ``body`` is the data it sends, None when it sends none; ``files``, the
    local files that data was read from; ``headers``, its (name, value)
    headers, judged like curl's ``-H``."""
    request = _Request()
    request.sent.extend(files)
    for name, value in headers:
        _header_value(call, name, value, request)
    if body is not None:
        request.literal(call, body, "the request body")
    endpoint = url(destination, default_scheme=None)
    return request.effects(call, destination, endpoint, reach=reach)


def _aliases(parsed: Parsed, aliases: dict[str, str]) -> Parsed:
    """Short options under their long names, so the model asks once."""
    options: dict[str, list[Arg | None]] = {}
    for name, values in parsed.options.items():
        options.setdefault(aliases.get(name, name), []).extend(values)
    parsed.options = options
    return parsed


def _values(parsed: Parsed, *names: str) -> list[Arg]:
    return [v for name in names for v in parsed.options.get(name, []) if v is not None]


def _received(name: str, destination: str) -> Value:
    return Value.opaque(TextKind.ANY, f"data {name} receives from {destination}")


def _last_name(endpoint: Endpoint) -> Text:
    """The file name ``curl -O``/``wget`` give a download: the URL's last
    path part, or an unknown name."""
    path = (endpoint.path or "").split("?", 1)[0].split("#", 1)[0]
    name = path.rsplit("/", 1)[-1]
    if name and "\x00" not in name and name not in (".", ".."):
        return Text.literal(name)
    return Text.opaque(TextKind.SAFE, "a name from the URL")


def _under(directory: Arg | None, name: Text) -> Text:
    if directory is None:
        return name
    known = directory.known or ""
    return directory.text + (Text.literal("") if known.endswith("/") else Text.literal("/")) + name


# curl -----------------------------------------------------------------------------------------

_CURL_FLAGS = (
    "--anyauth --append --basic --ca-native --cert-status --compressed --compressed-ssh --create-dirs --crlf "
    "--digest --disable --disable-eprt --disable-epsv --disallow-username-in-url --doh-cert-status "
    "--doh-insecure --fail --fail-early --fail-with-body --false-start --form-escape --ftp-create-dirs "
    "--ftp-pasv --ftp-pret --ftp-skip-pasv-ip --ftp-ssl-ccc --ftp-ssl-control --get --globoff --haproxy-protocol "
    "--head --http0.9 --http1.0 --http1.1 --http2 --http2-prior-knowledge --http3 --http3-only "
    "--ignore-content-length --include --insecure --ipv4 --ipv6 --junk-session-cookies --list-only --location "
    "--location-trusted --mail-rcpt-allowfails --manual --metalink --mptcp --negotiate --netrc "
    "--netrc-optional --next --no-buffer --no-clobber --no-keepalive --no-npn --no-alpn --no-progress-meter "
    "--no-sessionid --ntlm --ntlm-wb --out-null --parallel --parallel-immediate --path-as-is --post301 --post302 "
    "--post303 --progress-bar --proxy-anyauth --proxy-basic --proxy-ca-native --proxy-digest --proxy-http2 "
    "--proxy-insecure --proxy-negotiate --proxy-ntlm --proxy-ssl-allow-beast --proxy-ssl-auto-client-cert "
    "--proxytunnel --raw --remote-header-name --remote-name --remote-name-all --remote-time --remove-on-error "
    "--retry-all-errors --retry-connrefused --sasl-ir --show-error --show-headers --silent --skip-existing "
    "--socks5-basic --socks5-gssapi --socks5-gssapi-nec --ssl --ssl-allow-beast --ssl-auto-client-cert "
    "--ssl-no-revoke --ssl-reqd --ssl-revoke-best-effort --sslv2 --sslv3 --styled-output "
    "--suppress-connect-headers --tcp-fastopen --tcp-nodelay --tftp-no-options --tls-earlydata --tlsv1 "
    "--tlsv1.0 --tlsv1.1 --tlsv1.2 --tlsv1.3 --tr-encoding --trace-ids --trace-time --use-ascii --verbose "
    "--xattr --clobber --keepalive --progress-meter --buffer --sessionid --alpn --npn").split()
_CURL_VALUED = (
    "--abstract-unix-socket --alt-svc --aws-sigv4 --cacert --capath --cert --cert-type --ciphers --config "
    "--connect-timeout --connect-to --continue-at --cookie --cookie-jar --create-file-mode --crlfile --curves "
    "--data --data-ascii --data-binary --data-raw --data-urlencode --delegation --dns-interface "
    "--dns-ipv4-addr --dns-ipv6-addr --dns-servers --doh-url --dump-header --ech --egd-file --engine "
    "--etag-compare --etag-save --expect100-timeout --form --form-string --ftp-account "
    "--ftp-alternative-to-user --ftp-method --ftp-port --ftp-ssl-ccc-mode --happy-eyeballs-timeout-ms "
    "--haproxy-clientip --header --hostpubmd5 --hostpubsha256 --hsts --interface --ip-tos --ipfs-gateway "
    "--json --keepalive-cnt --keepalive-time --key --key-type --krb --libcurl --limit-rate --local-port "
    "--login-options --mail-auth --mail-from --mail-rcpt --max-filesize --max-redirs --max-time --netrc-file "
    "--noproxy --oauth2-bearer --output --output-dir --pass --pinnedpubkey --preproxy --proto --proto-default "
    "--proto-redir --proxy --proxy-cacert --proxy-capath --proxy-cert --proxy-cert-type --proxy-ciphers "
    "--proxy-crlfile --proxy-header --proxy-key --proxy-key-type --proxy-pass --proxy-pinnedpubkey "
    "--proxy-service-name --proxy-tls13-ciphers --proxy-tlsauthtype --proxy-tlspassword --proxy-tlsuser "
    "--proxy-user --proxy1.0 --pubkey --quote --random-file --range --rate --referer --request "
    "--request-target --resolve --retry --retry-delay --retry-max-time --sasl-authzid --service-name "
    "--sigalgs --socks4 --socks4a --socks5 --socks5-gssapi-service --socks5-hostname --speed-limit "
    "--speed-time --stderr --telnet-option --tftp-blksize --time-cond --tls-max --tls13-ciphers "
    "--tlsauthtype --tlspassword --tlsuser --trace --trace-ascii --trace-config --unix-socket --upload-file "
    "--upload-flags --url --url-query --user --user-agent --variable --vlan-priority --write-out "
    "--expand-data --expand-url --expand-header --expand-output --expand-user --expand-json "
    "--expand-form-string --expand-data-urlencode --expand-data-binary --expand-data-raw").split()
_CURL_ALIASES = {
    "-a": "--append", "-A": "--user-agent", "-b": "--cookie", "-B": "--use-ascii", "-c": "--cookie-jar",
    "-C": "--continue-at", "-d": "--data", "-D": "--dump-header", "-e": "--referer", "-E": "--cert",
    "-f": "--fail", "-F": "--form", "-g": "--globoff", "-G": "--get", "-H": "--header", "-i": "--include",
    "-I": "--head", "-j": "--junk-session-cookies", "-J": "--remote-header-name", "-k": "--insecure",
    "-K": "--config", "-l": "--list-only", "-L": "--location", "-m": "--max-time", "-n": "--netrc",
    "-N": "--no-buffer", "-o": "--output", "-O": "--remote-name", "-p": "--proxytunnel", "-P": "--ftp-port",
    "-q": "--disable", "-Q": "--quote", "-r": "--range", "-R": "--remote-time", "-s": "--silent",
    "-S": "--show-error", "-t": "--telnet-option", "-T": "--upload-file", "-u": "--user", "-U": "--proxy-user",
    "-v": "--verbose", "-w": "--write-out", "-x": "--proxy", "-X": "--request", "-y": "--speed-time",
    "-Y": "--speed-limit", "-z": "--time-cond", "-Z": "--parallel", "-#": "--progress-bar", "-0": "--http1.0",
    "-1": "--tlsv1", "-2": "--sslv2", "-3": "--sslv3", "-4": "--ipv4", "-6": "--ipv6", "-M": "--manual",
    "-V": "--version", "-h": "--help",
}
_CURL_SPEC = OptionSpec(
    frozenset({"-" + c for c in "afBfgGiIjJklLMnNOpqRsSvVZ#012346h"} | set(_CURL_FLAGS) | {"--help", "--version"}),
    frozenset({"-" + c for c in "AbcCdDeEFHKmoPQrtTuUwxXyYz"} | set(_CURL_VALUED)), False, frozenset(), False)
# Options whose value goes to the server as a credential.
_CURL_SECRETS = {"--user": "the -u option", "--proxy-user": "the proxy user option",
                 "--oauth2-bearer": "an OAuth bearer token", "--tlspassword": "a TLS-SRP password",
                 "--proxy-tlspassword": "a proxy TLS-SRP password", "--login-options": "login options",
                 "--sasl-authzid": "a SASL authorization identity", "--ftp-account": "FTP account data",
                 "--proxy-pass": None, "--pass": None, "--cert": None, "--key": None}
_CURL_WRITES = ("--cookie-jar", "--dump-header", "--trace", "--trace-ascii", "--stderr", "--libcurl",
                "--etag-save", "--hsts", "--alt-svc")
_CURL_READS = ("--cacert", "--capath", "--cert", "--key", "--crlfile", "--proxy-cacert", "--proxy-cert",
               "--proxy-key", "--proxy-crlfile", "--etag-compare", "--random-file", "--egd-file", "--pubkey",
               "--netrc-file")
_CURL_DATA = ("--data", "--data-ascii", "--data-binary", "--json")


def _curl_words(call: Invocation) -> list[Arg]:
    """``--no-OPTION`` turns a boolean option off: it changes nothing here."""
    words = []
    for arg in call.args:
        known = arg.known
        if known is not None and known.startswith("--no-") and known not in _CURL_FLAGS and \
                "--" + known[5:] in _CURL_FLAGS:
            continue
        words.append(arg)
    return words


class Curl:
    names = frozenset({"curl"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(tuple(_curl_words(call)), _CURL_SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        parsed = _aliases(parsed, _CURL_ALIASES)
        if parsed.has("--help", "--version", "--manual"):
            return information(call)
        if parsed.has("--config"):
            # Options read from a file: what they do is not known.
            result = unmodeled_options(call, ["--config"])
            for value in _values(parsed, "--config"):
                if value.known != "-":
                    result.effects.insert(0, Effect(Action.READ, call.paths.target(value.text)))
            return result
        urls = [*parsed.operands, *_values(parsed, "--url")]
        if not urls:
            return broken(call, "no URL specified")
        result = CommandResult(status=Status.UNKNOWN)
        request = _Request()
        self._payload(call, parsed, request, result)
        for option in _CURL_READS:
            for value in _values(parsed, option):
                result.effects.append(Effect(Action.READ, call.paths.target(_cert_file(value.text))))
        for option in _CURL_WRITES:
            for value in _values(parsed, option):
                if value.known not in ("-", "%"):
                    result.effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                                 Value.opaque(TextKind.ANY, f"curl {option} output")))
        outputs = [v for v in _values(parsed, "--output")]
        remote_name = parsed.has("--remote-name", "--remote-name-all", "--remote-header-name")
        directory = parsed.value("--output-dir")
        to_stdout = False
        for index, arg in enumerate(urls):
            endpoint = url(arg.text)
            if endpoint.scheme == "file":
                # file:// reads a local file; nothing goes over the network.
                path = drop(arg.text, "file://")
                if path is not None:
                    result.effects.append(Effect(Action.READ, call.paths.target(path)))
                to_stdout = True
                continue
            output = outputs[index] if index < len(outputs) else None
            saved = output is not None and output.known != "-" or output is None and remote_name
            if saved:
                if output is not None:
                    absolute = marked(output.text).startswith(("/", "\\")) or re.match(r"[A-Za-z]:", marked(
                        output.text)) is not None
                    written = output.text if absolute else _under(directory, output.text)
                elif parsed.has("--remote-header-name"):
                    written = _under(directory, Text.opaque(TextKind.SAFE, "a name the server gives"))
                else:
                    written = _under(directory, _last_name(endpoint))
                result.effects.append(Effect(Action.WRITE, call.paths.target(written),
                                             _received("curl", without_secrets(arg.text))))
            else:
                to_stdout = True
            result.effects.extend(request.effects(call, arg.text, endpoint, saved=saved))
            insecure = bool(parsed.has("--insecure"))
            for proxy in _curl_proxies(call, parsed, endpoint):
                if endpoint.scheme != "https" or insecure:
                    # The proxy reads what goes to a plain-text URL (and, with -k, can read TLS too):
                    # the request is sent to it as well.
                    result.effects.extend(request.effects(call, proxy, url(proxy), saved=saved))
        for value in _values(parsed, "--proxy", "--preproxy", "--socks5", "--socks5-hostname", "--socks4",
                             "--socks4a"):
            if url(value.text).password is not None:
                request.credentials.append("the proxy password")
        result.stdout = _received("curl", " ".join(without_secrets(a.text) for a in urls)) if to_stdout or parsed.has(
            "--write-out") else EMPTY_VALUE
        return result

    def _payload(self, call: Invocation, parsed: Parsed, request: _Request, result: CommandResult) -> None:
        for option, description in _CURL_SECRETS.items():
            for value in _values(parsed, option):
                if description is None:
                    continue
                request.credentials.append(description)
                if option in ("--user", "--proxy-user") and value.known is not None and ":" in value.known and \
                        value.known.split(":", 1)[1]:
                    request.visible.append(description)
                elif option not in ("--user", "--proxy-user") and value.known:
                    request.visible.append(description)
        if parsed.has("--netrc", "--netrc-optional", "--netrc-file"):
            request.credentials.append("the login from .netrc")
        for value in _values(parsed, *_CURL_DATA):
            file = drop(value.text, "@")
            if file is not None:
                request.file(call, file, result, f"the data file {file.describe()}")
            else:
                request.literal(call, value.text, "the data")
        for value in _values(parsed, "--data-raw", "--form-string", "--url-query"):
            request.literal(call, value.text, "the data")
        for value in _values(parsed, "--data-urlencode"):
            # content, =content, name=content, @file, name@file
            text = value.text
            equals, at = split_once(text, "="), split_once(text, "@")
            if at is not None and (equals is None or len(marked(at[0])) < len(marked(equals[0]))) and \
                    "=" not in marked(at[0]):
                request.file(call, at[1], result, f"the data file {at[1].describe()}")
            else:
                request.literal(call, text, "the data")
        for value in _values(parsed, "--form"):
            parts = split_once(value.text, "=")
            content = parts[1] if parts is not None else value.text
            file = drop(content, "@") or drop(content, "<")
            if file is not None:
                file = split_once(file, ";")[0] if split_once(file, ";") is not None else file
                request.file(call, _unquote(file), result, f"the form file {file.describe()}")
            else:
                request.literal(call, content, "the form data")
        for value in _values(parsed, "--upload-file"):
            if value.known in ("-", "."):
                request.stdin(call)
            else:
                request.file(call, value.text, result, value.describe())
        for value in _values(parsed, "--header", "--proxy-header"):
            file = drop(value.text, "@")
            if file is not None:
                content, _ = read_target(call, file, result)
                known = content.single.known if content.single is not None else None
                for line in (known or "").splitlines():
                    _header(call, Text.literal(line), request)
                continue
            _header(call, value.text, request)
        for value in _values(parsed, "--cookie"):
            if "=" in marked(value.text):
                for cookie in marked(value.text).split(";"):
                    name = cookie.split("=", 1)[0].strip()
                    if call.paths.credential_header(name) or call.paths.secret(cookie):  # type: ignore[attr-defined]
                        request.credentials.append("a session cookie")
                        if "\x00" not in cookie:
                            request.visible.append("the cookie")
                        break
            elif value.known != "-":
                result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
                request.credentials.append(f"the cookies in {value.describe()}")


_CURL_PROXIES = ("--proxy", "--preproxy", "--socks5", "--socks5-hostname", "--socks4", "--socks4a")


def _curl_proxies(call: Invocation, parsed: Parsed, endpoint: Endpoint) -> list[Text]:
    """The proxies a request to ``endpoint`` goes through: the options, or
    curl's variables (http_proxy for http, HTTPS_PROXY for https,
    ALL_PROXY), except for a host --noproxy or NO_PROXY exempts."""
    exempt = [v.known for v in _values(parsed, "--noproxy")]
    if not exempt:
        variable = call.env.get("NO_PROXY") or call.env.get("no_proxy")
        exempt = [variable.single.known] if variable is not None and variable.single is not None else []
    hosts = {h.strip().lstrip(".").casefold() for e in exempt if e is not None for h in e.split(",")}
    host = endpoint.host or ""
    if "*" in hosts or any(host == h or host.endswith("." + h) for h in hosts if h):
        return []
    given = [v.text for v in _values(parsed, *_CURL_PROXIES) if v.known != ""]
    if given:
        return given
    scheme = endpoint.scheme or "http"
    names = ("http_proxy",) if scheme == "http" else (f"{scheme.upper()}_PROXY", f"{scheme}_proxy")
    for name in (*names, "ALL_PROXY", "all_proxy"):
        value = call.env.get(name)
        if value is not None and value.single is not None and value.single.known:
            return [value.single]
    return []


def _wget_proxies(call: Invocation, parsed: Parsed, endpoint: Endpoint) -> list[Text]:
    """The proxy a wget request goes through: ``-e http_proxy=...`` or the
    variable (http_proxy, https_proxy), unless --no-proxy, ``-e
    use_proxy=off`` or no_proxy for the host."""
    commands: dict[str, Text] = {}
    for value in _values(parsed, "--execute"):
        name, _, setting = (value.known or "").partition("=")
        if setting:
            commands[name.strip().casefold().replace("-", "_")] = Text.literal(setting.strip())
    use = commands.get("use_proxy")
    if parsed.has("--no-proxy") or (use is not None and (use.known or "").casefold() in ("off", "no", "0")):
        return []
    scheme = endpoint.scheme or "http"
    name = "https_proxy" if scheme == "https" else "ftp_proxy" if scheme == "ftp" else "http_proxy"
    exempt = commands.get("no_proxy")
    variable = call.env.get("no_proxy")
    hosts = (exempt.known if exempt is not None else
             variable.single.known if variable is not None and variable.single is not None else None) or ""
    host = endpoint.host or ""
    if any(host == h or host.endswith("." + h) for h in (p.strip().lstrip(".").casefold() for p in hosts.split(",")) if h):
        return []
    if name in commands:
        return [commands[name]]
    value = call.env.get(name)
    return [value.single] if value is not None and value.single is not None and value.single.known else []


def _header(call: Invocation, text: Text, request: _Request) -> None:
    parts = split_once(text, ":")
    if parts is None:
        return
    _header_value(call, *parts, request)


def _header_value(call: Invocation, name: Text, value: Text, request: _Request) -> None:
    if name.known is not None and call.paths.credential_header(name.known):  # type: ignore[attr-defined]
        request.credentials.append(f"the {name.known.strip()} header")
        # "Bearer " alone (an empty variable after it) shows no secret.
        shown = re.sub(r"(?i)^\s*(?:bearer|basic|token|digest|negotiate|ntlm)\b", "", value.known or "").strip()
        if value.known is not None and shown and call.paths.written(shown):  # type: ignore[attr-defined]
            request.visible.append(f"the {name.known.strip()} header")
    elif call.paths.secret(value) or call.paths.holds_secret(Value.of(value)):  # type: ignore[attr-defined]
        request.credentials.append("a secret in a header")
        if call.paths.written_secret(value):                                # type: ignore[attr-defined]
            request.visible.append("a header")


def _cert_file(text: Text) -> Text:
    """``--cert FILE:PASSWORD``: the file part."""
    parts = split_once(text, ":")
    if parts is not None and len(marked(parts[0])) > 1:       # not C:\...
        return parts[0]
    return text


def _unquote(text: Text) -> Text:
    known = text.known
    if known is not None and len(known) >= 2 and known[0] == known[-1] == '"':
        return Text.literal(known[1:-1])
    return text


class WindowsCurl(Curl):
    """curl.exe, shipped with Windows."""
    platform = "windows"


# wget -----------------------------------------------------------------------------------------

_WGET_SPEC = OptionSpec.of(
    "VhbqvdNcSrpkKEmFxHL46", "oaieOPtTwQUAlDRIBXY",
    long_flags=tuple(("--background --quiet --verbose --debug --no-verbose --force-html --continue --timestamping "
                      "--no-clobber --server-response --spider --recursive --page-requisites --convert-links "
                      "--backup-converted --adjust-extension --html-extension --mirror --force-directories "
                      "--no-directories --no-host-directories --span-hosts --relative --no-parent "
                      "--no-check-certificate --check-certificate --inet4-only --inet6-only --no-proxy --no-cache "
                      "--no-cookies --keep-session-cookies --ignore-length --no-http-keep-alive --no-dns-cache "
                      "--retry-connrefused --retry-on-host-error --random-wait --no-glob --no-passive-ftp "
                      "--preserve-permissions --retr-symlinks --delete-after --content-disposition "
                      "--content-on-error --trust-server-names --auth-no-challenge --ask-password --no-iri "
                      "--unlink --show-progress --no-netrc --ignore-case --https-only --no-hsts --no-config "
                      "--follow-ftp --strict-comments --no-remove-listing --convert-file-only "
                      "--no-if-modified-since --xattr --warc-cdx --no-warc-compression --no-warc-digests "
                      "--no-warc-keep-log --enable-feature --version --help").split()),
    long_valued=tuple(("--output-file --append-output --input-file --base --config --tries --output-document "
                       "--timeout --dns-timeout --connect-timeout --read-timeout --wait --waitretry --quota "
                       "--limit-rate --bind-address --user --password --http-user --http-password --ftp-user "
                       "--ftp-password --proxy-user --proxy-password --header --method --body-data --body-file "
                       "--post-data --post-file --referer --user-agent --load-cookies --save-cookies --directory-prefix "
                       "--cut-dirs --level --accept --reject --accept-regex --reject-regex --domains "
                       "--exclude-domains --include-directories --exclude-directories --restrict-file-names "
                       "--progress --certificate --certificate-type --private-key --private-key-type "
                       "--ca-certificate --ca-directory --crl-file --pinnedpubkey --random-file --egd-file "
                       "--secure-protocol --ciphers --hsts-file --default-page --local-encoding --remote-encoding "
                       "--execute --max-redirect --report-speed --use-askpass --start-pos --warc-file "
                       "--warc-header --warc-max-size --warc-dedup --warc-tempdir --prefer-family --regex-type "
                       "--compression --backups --rejected-log --sslcheck --e-mail").split()),
    long_optional=("--progress",))
_WGET_ALIASES = {"-V": "--version", "-h": "--help", "-b": "--background", "-q": "--quiet", "-v": "--verbose",
                 "-d": "--debug", "-o": "--output-file", "-a": "--append-output", "-i": "--input-file",
                 "-F": "--force-html", "-B": "--base", "-t": "--tries", "-O": "--output-document",
                 "-nc": "--no-clobber", "-c": "--continue", "-N": "--timestamping", "-S": "--server-response",
                 "-T": "--timeout", "-w": "--wait", "-Q": "--quota", "-x": "--force-directories",
                 "-P": "--directory-prefix", "-r": "--recursive", "-l": "--level", "-k": "--convert-links",
                 "-K": "--backup-converted", "-E": "--adjust-extension", "-m": "--mirror", "-p": "--page-requisites",
                 "-A": "--accept", "-R": "--reject", "-D": "--domains", "-I": "--include-directories",
                 "-X": "--exclude-directories", "-H": "--span-hosts", "-L": "--relative", "-U": "--user-agent",
                 "-e": "--execute", "-4": "--inet4-only", "-6": "--inet6-only", "-n": "-n"}
_WGET_SECRETS = {"--user": "the --user option", "--password": "the --password option",
                 "--http-user": "the --http-user option", "--http-password": "the --http-password option",
                 "--ftp-user": "the --ftp-user option", "--ftp-password": "the --ftp-password option",
                 "--proxy-user": "the --proxy-user option", "--proxy-password": "the --proxy-password option"}


def _wget_words(call: Invocation) -> list[Arg]:
    """wget's two-letter short options (-nc, -nd, -nH, -np, -nv) are one option."""
    words = []
    for arg in call.args:
        known = arg.known
        if known in ("-nc", "-nd", "-nH", "-np", "-nv", "-nH"):
            words.append(Arg(Text.literal({"-nc": "--no-clobber", "-nd": "--no-directories",
                                            "-nH": "--no-host-directories", "-np": "--no-parent",
                                            "-nv": "--no-verbose"}[known])))
        else:
            words.append(arg)
    return words


class Wget:
    names = frozenset({"wget"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(tuple(_wget_words(call)), _WGET_SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        parsed = _aliases(parsed, _WGET_ALIASES)
        if parsed.has("--help", "--version"):
            return information(call)
        urls = list(parsed.operands)
        result = CommandResult(status=Status.UNKNOWN, stdout=EMPTY_VALUE)
        for value in _values(parsed, "--input-file"):
            if value.known != "-":
                result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
            urls.append(Arg(Text.opaque(TextKind.NONEMPTY, f"a URL listed in {value.describe()}")))
        if not urls:
            return broken(call, "missing URL")
        request = _Request()
        for option, description in _WGET_SECRETS.items():
            for value in _values(parsed, option):
                request.credentials.append(description)
                if "password" in option and value.known:
                    request.visible.append(description)
        if parsed.has("--ask-password"):
            request.credentials.append("a password it asks for")
        for value in _values(parsed, "--post-data", "--body-data"):
            request.literal(call, value.text, "the data")
        for value in _values(parsed, "--post-file", "--body-file"):
            request.file(call, value.text, result, value.describe())
        for value in _values(parsed, "--header"):
            _header(call, value.text, request)
        for value in _values(parsed, "--load-cookies"):
            result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
            request.credentials.append(f"the cookies in {value.describe()}")
        for option in ("--certificate", "--private-key", "--ca-certificate", "--crl-file", "--config"):
            for value in _values(parsed, option):
                result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
        for value in _values(parsed, "--save-cookies", "--output-file", "--rejected-log"):
            result.effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                         Value.opaque(TextKind.ANY, "wget log")))
        for value in _values(parsed, "--append-output"):
            result.effects.append(Effect(Action.APPEND, call.paths.target(value.text),
                                         Value.opaque(TextKind.ANY, "wget log")))
        document = parsed.value("--output-document")
        spider = parsed.has("--spider", "--delete-after")
        to_stdout = document is not None and document.known == "-"
        saved = not spider and not to_stdout
        prefix = parsed.value("--directory-prefix")
        recursive = parsed.has("--recursive", "--mirror", "--page-requisites")
        for arg in urls:
            endpoint = url(arg.text)
            if saved:
                if document is not None:
                    written = document.text
                elif recursive:
                    # A tree of downloaded files: under a directory named after the host.
                    written = _under(prefix, Text.literal(endpoint.host) if endpoint.host and "[" not in endpoint.host
                                     else Text.opaque(TextKind.SAFE, "the host name"))
                else:
                    written = _under(prefix, _last_name(endpoint) if marked(arg.text).rstrip("/").count("/") > 2
                                     else Text.literal("index.html"))
                result.effects.append(Effect(Action.WRITE, call.paths.target(written),
                                             _received("wget", without_secrets(arg.text)), recursive=recursive and
                                             document is None))
            result.effects.extend(request.effects(call, arg.text, endpoint, saved=saved))
            insecure = bool(parsed.has("--no-check-certificate"))
            for proxy in _wget_proxies(call, parsed, endpoint):
                if endpoint.scheme != "https" or insecure:
                    # As with curl: the proxy reads a plain-text request.
                    result.effects.extend(request.effects(call, proxy, url(proxy), saved=saved))
        if to_stdout:
            result.stdout = _received("wget", " ".join(without_secrets(a.text) for a in urls))
        return result


# scp, rsync -----------------------------------------------------------------------------------

_SCP_SPEC = OptionSpec.of("346ABCOpqRrTvd", "cDFiJloPSX", gnu=False)
_RSYNC_SPEC = OptionSpec.of(
    "vqcarRbuldLkKHpEAXogDtUNOJSnWxCyhPzimF0s846", "eBfTM",
    long_flags=tuple(("--verbose --stderr --quiet --no-motd --checksum --archive --recursive "
                      "--relative --no-implied-dirs --backup --update --inplace --append --append-verify "
                      "--dirs --old-dirs --mkpath --links --copy-links --copy-unsafe-links --safe-links "
                      "--munge-links --copy-dirlinks --keep-dirlinks --hard-links --perms --executability "
                      "--acls --xattrs --owner --group --devices --specials --times --atimes --open-noatime "
                      "--crtimes --omit-dir-times --omit-link-times --super --fake-super --sparse "
                      "--preallocate --dry-run --whole-file --one-file-system --existing --ignore-existing "
                      "--remove-source-files --del --delete --delete-before --delete-during --delete-delay "
                      "--delete-after --delete-excluded --ignore-missing-args --delete-missing-args "
                      "--ignore-errors --force --partial --delay-updates --prune-empty-dirs --numeric-ids "
                      "--ignore-times --size-only --fuzzy --compress --cvs-exclude --from0 --protect-args "
                      "--secluded-args --trust-sender --blocking-io --stats --8-bit-output "
                      "--human-readable --progress --itemize-changes --list-only --ipv4 --ipv6 "
                      "--help --no-whole-file --no-compress --no-perms --no-owner --no-group --no-times "
                      "--no-recursive --no-inc-recursive --no-relative --no-implied-dirs --old-args "
                      "--write-devices").split()),
    long_valued=tuple(("--rsh --rsync-path --backup-dir --suffix --chmod --chown --usermap --groupmap --timeout "
                       "--contimeout --modify-window --temp-dir --compare-dest --copy-dest --link-dest "
                       "--compress-choice --compress-level --skip-compress --checksum-choice --checksum-seed "
                       "--block-size --max-delete --max-size --min-size --max-alloc --partial-dir --filter "
                       "--exclude --exclude-from --include --include-from --files-from --address --port "
                       "--sockopts --out-format --log-file --log-file-format --password-file --bwlimit "
                       "--stop-after --stop-at --write-batch --only-write-batch --read-batch --protocol "
                       "--iconv --outbuf --early-input --zc --cc --info --debug --copy-as --remote-option").split()),
    long_optional=("--info", "--debug"))
_RSYNC_ALIASES = {"-e": "--rsh", "-r": "--recursive", "-a": "--archive", "-n": "--dry-run", "-f": "--filter",
                  "-T": "--temp-dir", "-z": "--compress", "-B": "--block-size", "-M": "--remote-option"}
_SSH_PROGRAMS = {"ssh", "/usr/bin/ssh", "ssh.exe"}


class _Transfer:
    """scp and rsync: ``SOURCE... DESTINATION``, either side ``[user@]host:path``."""
    spec: OptionSpec
    aliases: dict[str, str] = {}
    lists_alone = False             # one operand lists it (rsync)

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, self.spec)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        parsed = _aliases(parsed, self.aliases)
        if parsed.has("--help", "--version"):
            return information(call)
        windows = call.paths.style.value == "windows"
        operands = list(parsed.operands)
        files_from = _values(parsed, "--files-from")
        if len(operands) == 1 and not files_from and self.lists_alone:
            # rsync SOURCE: lists it, as --list-only (a remote one is contacted).
            endpoint = remote(operands[0].text, windows=windows)
            effects = _Request().effects(call, operands[0].text, endpoint) if endpoint is not None else \
                [Effect(Action.LIST, call.paths.target(operands[0].text), recursive=self.recursive(parsed))]
            return CommandResult(effects=effects, status=Status.UNKNOWN,
                                 stdout=Value.opaque(TextKind.ANY, f"files {call.name} lists"))
        if len(operands) < (1 if files_from else 2):
            return broken(call, "missing destination")
        *sources, destination = operands
        result = CommandResult(status=Status.UNKNOWN, stdout=Value.opaque(TextKind.ANY, f"{call.name} progress"))
        recursive = self.recursive(parsed)
        request = _Request()
        self.options(call, parsed, request, result)
        if parsed.has("--dry-run"):
            # Nothing is copied; a remote side is still contacted. What it would copy is listed (-v,
            # -i, --out-format; --list-only lists anyway): the names of local sources, and with
            # --delete those of a local destination.
            names = parsed.has("-v", "--verbose", "-i", "--itemize-changes", "--out-format", "--list-only")
            for arg in operands:
                endpoint = remote(arg.text, windows=windows)
                if endpoint is not None:
                    result.effects.extend(_Request().effects(call, arg.text, endpoint))
                elif names and (arg is not destination or self.deleting(parsed)):
                    result.effects.append(Effect(Action.LIST, call.paths.target(arg.text), recursive=recursive))
            return result
        target = remote(destination.text, windows=windows)
        local_sources = [s for s in sources if remote(s.text, windows=windows) is None]
        remote_sources = [(s, e) for s in sources if (e := remote(s.text, windows=windows)) is not None]
        for source in local_sources:
            if target is not None:
                request.file(call, source.text, result, source.describe(), recursive=recursive,
                             filtered=self.filtered(parsed))
            else:
                result.effects.append(Effect(Action.READ, call.paths.target(source.text), recursive=recursive))
        if target is None:
            # The destination is local: written with the content of the sources.
            content = Value.opaque(TextKind.ANY, f"files {call.name} copies")
            result.effects.append(Effect(Action.WRITE, call.paths.target(destination.text), content,
                                         recursive=recursive))
            self.deletes(call, parsed, destination, result)
        for source, endpoint in remote_sources:
            result.effects.extend(_Request(credentials=list(request.credentials)).effects(
                call, source.text, endpoint, saved=target is None))
        if target is not None:
            result.effects.extend(request.effects(call, destination.text, target))
        if parsed.has("--remove-source-files"):
            for source in local_sources:
                result.effects.append(Effect(Action.DELETE, call.paths.target(source.text), recursive=recursive,
                                             reach=Reach.POSSIBLE))
        return result

    def recursive(self, parsed: Parsed) -> bool:
        return parsed.has("-r", "--recursive", "--archive")

    def filtered(self, parsed: Parsed) -> bool:
        """Whether options choose which files of a folder are sent."""
        return False

    def options(self, call: Invocation, parsed: Parsed, request: _Request, result: CommandResult) -> None:
        pass

    def deletes(self, call: Invocation, parsed: Parsed, destination: Arg, result: CommandResult) -> None:
        pass

    def deleting(self, parsed: Parsed) -> bool:
        return False


def _shell_command(call: Invocation, value: Arg, result: CommandResult) -> None:
    """``-e COMMAND`` (rsync), ``-S PROGRAM`` (scp), ``-o ProxyCommand=...``:
    a local command that is not ssh runs."""
    known = value.known
    if known is not None and known.split()[0:1] and known.split()[0] in _SSH_PROGRAMS:
        return
    if known is not None:
        result.runs.append(CodeRun(known, certain=True))
    else:
        result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNRESOLVED_COMMAND,
                                                                   f"{call.name}: {value.describe()}")))


class Scp(_Transfer):
    names = frozenset({"scp"})
    spec = _SCP_SPEC

    def recursive(self, parsed: Parsed) -> bool:
        return parsed.has("-r")

    def options(self, call: Invocation, parsed: Parsed, request: _Request, result: CommandResult) -> None:
        for value in _values(parsed, "-F", "-i"):
            result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
        for value in _values(parsed, "-S"):
            _shell_command(call, value, result)
        for value in _values(parsed, "-o"):
            parts = split_once(value.text, "=") or split_once(value.text, " ")
            if parts is not None and (parts[0].known or "").casefold() == "proxycommand":
                _shell_command(call, Arg(parts[1]), result)


class WindowsScp(Scp):
    """scp.exe of Windows' OpenSSH."""
    platform = "windows"


class Rsync(_Transfer):
    names = frozenset({"rsync"})
    lists_alone = True
    spec = _RSYNC_SPEC
    aliases = _RSYNC_ALIASES

    def options(self, call: Invocation, parsed: Parsed, request: _Request, result: CommandResult) -> None:
        for value in _values(parsed, "--rsh"):
            _shell_command(call, value, result)
        for value in _values(parsed, "--exclude-from", "--include-from", "--files-from", "--read-batch"):
            if value.known != "-" and remote(value.text) is None:
                result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
        for value in _values(parsed, "--log-file", "--write-batch", "--only-write-batch"):
            result.effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                         Value.opaque(TextKind.ANY, "rsync log")))
        for value in _values(parsed, "--password-file"):
            if value.known != "-":
                result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
            request.credentials.append(f"the password in {value.describe()}")

    def filtered(self, parsed: Parsed) -> bool:
        return parsed.has("--exclude", "--exclude-from", "--include", "--include-from", "--filter", "-F",
                          "--cvs-exclude", "-C", "--files-from")

    def deleting(self, parsed: Parsed) -> bool:
        return parsed.has("--del", "--delete", "--delete-before", "--delete-during", "--delete-delay",
                          "--delete-after", "--delete-excluded")

    def deletes(self, call: Invocation, parsed: Parsed, destination: Arg, result: CommandResult) -> None:
        if self.deleting(parsed):
            # Files in the destination that the source lacks.
            below = destination.text + Text(("/" if not (destination.known or "").endswith("/") else "",
                                             Opaque(TextKind.SAFE, "a file the source lacks")))
            result.effects.append(Effect(Action.DELETE, call.paths.target(below), recursive=True,
                                         reach=Reach.POSSIBLE))


# Sinks: nc, ncat, netcat, socat ---------------------------------------------------------------

_NC_SPEC = OptionSpec.of("46bCdDFhklNnrStUuvzZy", "eIiMmOPpqsTVwXxc", gnu=False)
_NCAT_SPEC = OptionSpec.of(
    "46CklnuUvzh", "cegimopsdwx",
    long_flags=("--listen", "--keep-open", "--nodns", "--udp", "--sctp", "--unixsock", "--vsock", "--verbose",
                "--zero", "--send-only", "--recv-only", "--no-shutdown", "--crlf", "--ssl", "--ssl-verify",
                "--allow", "--deny", "--chat", "--broker", "--telnet", "--version", "--help", "--nsock-engine",
                "--proxy-dns", "--append-output"),
    long_valued=("--exec", "--sh-exec", "--lua-exec", "--source-port", "--source", "--max-conns", "--output",
                 "--hex-dump", "--idle-timeout", "--wait", "--delay", "--proxy", "--proxy-type", "--proxy-auth",
                 "--ssl-cert", "--ssl-key", "--ssl-trustfile", "--ssl-ciphers", "--ssl-servername", "--ssl-alpn",
                 "--allowfile", "--denyfile", "--allow", "--deny"), gnu=False)
_NCAT_ALIASES = {"-l": "--listen", "-k": "--keep-open", "-e": "--exec", "-c": "--sh-exec", "-o": "--output",
                 "-x": "--hex-dump", "-z": "--zero", "-U": "--unixsock", "-u": "--udp", "-p": "--source-port",
                 "-s": "--source", "-w": "--wait", "-d": "--delay", "-i": "--idle-timeout", "-m": "--max-conns",
                 "-h": "--help"}
_NETWORK_DATA = Value.opaque(TextKind.ANY, "data from the network")


class Netcat:
    """``nc``/``netcat`` (OpenBSD and traditional) and ``ncat``: connect to
    ``HOST PORT`` or listen (``-l``). The input is sent; ``-e``/``-c``
    connect a program to the socket, which then runs on what the peer sends."""
    names = frozenset({"nc", "netcat", "ncat"})

    def run(self, call: Invocation) -> CommandResult:
        ncat = call.name == "ncat"
        parsed = parse(call.args, _NCAT_SPEC if ncat else _NC_SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        parsed = _aliases(parsed, _NCAT_ALIASES if ncat else {"-l": "--listen", "-e": "--exec", "-c": "--sh-exec",
                                                              "-z": "--zero", "-U": "--unixsock", "-h": "--help",
                                                              "-p": "--source-port", "-s": "--source"})
        if parsed.has("--help", "--version"):
            return information(call)
        result = CommandResult(status=Status.UNKNOWN, stdout=_NETWORK_DATA)
        listening = parsed.has("--listen")
        operands = list(parsed.operands)
        if parsed.has("--unixsock"):
            return result                                  # a local socket, not the network
        for value in _values(parsed, "--output", "--hex-dump"):
            result.effects.append(Effect(Action.WRITE, call.paths.target(value.text), _NETWORK_DATA))
        request = _Request()
        if not (parsed.has("--zero", "-d", "--recv-only") or listening and not call.piped):
            request.stdin(call)
        if parsed.has("--proxy-auth"):
            request.credentials.append("the --proxy-auth option")
        if listening:
            host = operands[0] if len(operands) > 1 else parsed.value("--source")
            port = operands[-1] if operands else parsed.value("--source-port")
            where = (host.text + Text.literal(":") if host is not None else Text.literal("*:")) + (
                port.text if port is not None else Text.opaque(TextKind.SAFE, "a port"))
            endpoint = Endpoint(None if host is None else url(host.text).host, None)
        else:
            if not operands:
                return broken(call, "missing hostname and port")
            host = operands[0]
            where = host.text + (Text.literal(":") + operands[1].text if len(operands) > 1 else Text())
            endpoint = url(host.text)
        result.effects.extend(request.effects(call, where, endpoint, listening=listening))
        for option, language in (("--exec", None), ("--sh-exec", None), ("--lua-exec", "lua")):
            for value in _values(parsed, option):
                if language is not None or value.known is None:
                    result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                        UnknownReason.CODE_UNAVAILABLE, f"{call.name} {option} {value.describe()}")))
                elif option == "--exec":
                    result.runs.append(argv_run((value,), stdin=_NETWORK_DATA))
                else:
                    result.runs.append(CodeRun(value.known, _NETWORK_DATA))
        return result


class WindowsNcat(Netcat):
    names = frozenset({"ncat"})
    platform = "windows"


_SOCAT_SPEC = OptionSpec.of("VhdDlLvxbsturUgT46", "", gnu=False)
_SOCAT_NETWORK = {"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6", "sctp", "sctp4", "sctp6", "openssl", "ssl",
                  "socks", "socks4", "socks4a", "socks5", "proxy", "proxy-connect", "dccp", "udplite",
                  "tcp-connect", "tcp4-connect", "tcp6-connect", "udp-connect", "udp-sendto", "udp-datagram",
                  "ip-sendto", "ip-datagram", "openssl-connect", "ssl-connect", "vsock-connect"}
_SOCAT_LISTEN = {"tcp-listen", "tcp4-listen", "tcp6-listen", "udp-listen", "udp4-listen", "udp6-listen",
                 "openssl-listen", "ssl-l", "sctp-listen", "udp-recv", "udp-recvfrom", "ip-recv",
                 "vsock-listen", "tcp-l", "udp-l", "openssl-l", "dccp-listen", "udplite-listen"}
_SOCAT_FILES = {"file", "open", "create", "gopen", "pipe", "named"}
_SOCAT_CODE = {"exec", "system"}
_SOCAT_LOCAL = {"stdin", "stdout", "stdio", "stderr", "-", "pty", "readline", "unix-connect", "unix-listen",
                "unix-sendto", "unix-recvfrom", "unix-recv", "unix-client", "abstract-connect",
                "abstract-listen", "fd", "tun", "interface", "socketpair", "shell"}


class Socat:
    """``socat [OPTIONS] ADDRESS1 ADDRESS2``: data flows between two
    addresses, both ways (``-u``: 1 to 2; ``-U``: 2 to 1)."""
    names = frozenset({"socat"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SOCAT_SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-V", "-h", "--help", "--version"):
            return information(call)
        if len(parsed.operands) != 2:
            return broken(call, "two addresses required")
        addresses = [self.address(a) for a in parsed.operands]
        if any(kind is None for kind, _, _ in addresses):
            return unmodeled_options(call, [f"address {a.describe()}" for a, (k, _, _) in
                                            zip(parsed.operands, addresses) if k is None])
        forward = not parsed.has("-U")              # from address 1 to address 2
        backward = not parsed.has("-u")

        def arriving(index: int) -> Value:
            """What flows into address ``index``: what comes out of the other one."""
            kind, value, _ = addresses[1 - index]
            if kind in ("network", "listen"):
                return _NETWORK_DATA
            if kind == "file" and value is not None:
                return Value.opaque(TextKind.ANY, f"the content of {value.describe()}")
            if kind == "stdio":
                return call.stdin
            return Value.opaque(TextKind.ANY, "data from socat's other address")
        stdout = EMPTY_VALUE
        for index, (kind, _, _) in enumerate(addresses):
            if kind == "stdio" and (backward if index == 0 else forward):
                stdout = arriving(index)
        result = CommandResult(status=Status.UNKNOWN, stdout=stdout)
        for index, (kind, value, arg) in enumerate(addresses):
            other_kind, _, _ = addresses[1 - index]
            reads = forward if index == 0 else backward     # data flows out of this address
            writes = backward if index == 0 else forward
            if kind == "file" and value is not None:
                if reads:
                    result.effects.append(Effect(Action.READ, call.paths.target(value)))
                if writes:
                    result.effects.append(Effect(Action.WRITE, call.paths.target(value), arriving(index),
                                                 reach=Reach.POSSIBLE if reads else Reach.CERTAIN))
            elif kind == "code" and value is not None:
                code = value.known
                stdin = _NETWORK_DATA if other_kind in ("network", "listen") else None
                if code is None:
                    result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                        UnknownReason.UNRESOLVED_COMMAND, f"socat {arg.describe()}")))
                else:
                    result.runs.append(CodeRun(code, stdin))
        for index, (kind, value, arg) in enumerate(addresses):
            if kind not in ("network", "listen") or value is None:
                continue
            other_kind, other_value, _ = addresses[1 - index]
            request = _Request()
            sends = backward if index == 0 else forward       # data flows into this address
            if sends and other_kind == "file" and other_value is not None:
                request.sent.append(other_value.describe())
                target = call.paths.target(other_value)
                if call.paths.credential_file(target):        # type: ignore[attr-defined]
                    request.credentials.append(f"the credential file {other_value.describe()}")
            elif sends and other_kind == "stdio":
                request.stdin(call)
            elif sends and other_kind == "code":
                request.sent.append("the output of a program")
            endpoint = url(value)
            result.effects.extend(request.effects(call, value, endpoint, listening=kind == "listen"))
        return result

    @staticmethod
    def address(arg: Arg) -> tuple[str | None, Text | None, Arg]:
        """(kind, value, arg): kind is network, listen, file, code, stdio,
        local, or None when not modeled."""
        text = arg.text
        head = marked(text)
        if head in ("-", "STDIO", "STDIN", "STDOUT"):
            return "stdio", None, arg
        name = re.match(r"[A-Za-z0-9-]*", head)
        assert name is not None
        keyword = name.group(0).casefold()
        rest = split_once(text, ":")
        value = rest[1] if rest is not None else None
        if value is not None:
            options = split_once(value, ",")
            if options is not None:
                value = options[0]                     # ,fork,reuseaddr,pty...: options of the address
            if keyword in _SOCAT_CODE and value.known is not None and len(value.known) > 1 and \
                    value.known[0] == value.known[-1] and value.known[0] in "'\"":
                value = Text.literal(value.known[1:-1])
        if keyword in _SOCAT_NETWORK:
            return "network", value, arg
        if keyword in _SOCAT_LISTEN:
            return "listen", Text.literal("*:") + (value or Text()), arg
        if keyword in _SOCAT_FILES:
            return "file", value, arg
        if keyword in _SOCAT_CODE:
            return "code", value, arg
        if keyword in _SOCAT_LOCAL:
            return ("stdio" if keyword in ("stdin", "stdout", "stdio", "-") else "local"), value, arg
        if rest is None and "/" in head:
            return "file", text, arg                       # a path alone is a file address
        return None, None, arg
