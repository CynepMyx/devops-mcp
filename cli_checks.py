"""Read-only forms of DevOps CLIs (0.6.4).

Each check takes the shell words of one sub-command and returns READ, SECRET or ASK.
READ passes without confirmation. SECRET is a read whose purpose is to print a secret
('vault kv get', 'kubectl get secret -o yaml', 'terraform output'): it asks, and the
refusal says why, because the output lands in the conversation transcript. ASK is
everything else: writes, forms that hang until the timeout (follow, watch, TUIs),
options that write a file or run a program, and any option or subcommand not listed.

Subcommands and options are allowlists, as in command_args (0.6.2): an option nobody
listed asks, and so does a GNU abbreviation of a listed one. Programs are matched by
bare name only: a binary called nginx in another directory is not nginx.

The read forms come from two places: the DevOps CLIs asked for on 01.12.2026, and the
programs that actually needed confirmed=true for reads in the audit log (wp-cli, mysql,
nginx, crontab, openssl...), which is where the confirmations were going.
"""
import re

READ, SECRET, ASK = "read", "secret", "ask"


# --- option parsing -----------------------------------------------------------------------

def _parse(t, spec, start=1, style="gnu"):
    """Split words into options and the rest, or None if an option is not allowed.

    spec(words) gives (value options, flag options) valid after the positional words
    seen so far; names are bare ('n', 'namespace'). gnu: '--name[=v]', '--name v',
    clustered '-abc', '-n v', '-nv', '-n=v'. go: '-name' or '--name', '-name=v' or
    '-name v' for value options; a flag takes a value only with '=' ('-write=false'),
    because Go's flag package reads '-write false' as the flag and a word 'false'.
    """
    words: list[str] = []
    opts: dict[str, list] = {}
    i = start
    while i < len(t):
        tok = t[i]
        if tok == "--":
            words.extend(t[i + 1:])
            break
        values, flags = spec(words)
        if tok.startswith("-") and len(tok) > 1 and (style == "go" or tok.startswith("--")):
            name, eq, val = tok.lstrip("-").partition("=")
            if name in values:
                if not eq:
                    if i + 1 >= len(t):
                        return None
                    i += 1
                    val = t[i]
                opts.setdefault(name, []).append(val)
            elif name in flags:
                opts.setdefault(name, []).append(val if eq else None)
            else:
                return None
        elif tok.startswith("-") and len(tok) > 1:
            j = 1
            while j < len(tok):
                ch = tok[j]
                if ch in values:
                    val = tok[j + 1:]
                    if val.startswith("="):
                        val = val[1:]
                    if not val:
                        if i + 1 >= len(t):
                            return None
                        i += 1
                        val = t[i]
                    opts.setdefault(ch, []).append(val)
                    break
                if ch not in flags:
                    return None
                opts.setdefault(ch, []).append(None)
                j += 1
        else:
            words.append(tok)
        i += 1
    return words, opts


def _fixed(values=(), flags=()):
    values, flags = set(values), set(flags)
    return lambda words: (values, flags)


def _has(opts, *names):
    return any(n in opts for n in names)


def _val(opts, *names):
    for n in names:
        for v in reversed(opts.get(n, [])):
            if v is not None:
                return v
    return None


def _vals(opts, *names):
    return [v for n in names for v in opts.get(n, []) if v is not None]


# Go's strconv.ParseBool; anything else is an error there and 'not set' here
_GO_TRUE = {"1", "t", "T", "TRUE", "true", "True"}
_GO_FALSE = {"0", "f", "F", "FALSE", "false", "False"}


def _false(opts, name):
    return bool(opts.get(name)) and opts[name][-1] in _GO_FALSE


def _on(opts, name):
    """A flag that is set: '-check' or '-check=true', not '-check=false' or '-check=F' (review
    of 0.6.4: 'terraform fmt -check=false' rewrote files and passed as a read)."""
    return bool(opts.get(name)) and (opts[name][-1] is None or opts[name][-1] in _GO_TRUE)


# --- where a client sends the credentials it finds on the server --------------------------
# A read that takes both a target address and credentials from local files or config can
# hand those credentials to a server of the caller's choice: 'vault -address=URL' sends the
# token from ~/.vault-token, 'mysql -h HOST' the password from ~/.my.cnf, 'logcli --addr URL
# --password-file F' the file. Such addresses are allowed only when they are this machine.

def _local_host(host):
    """Loopback literals, 'localhost' and socket paths only: '127.evil.example' is a name."""
    import ipaddress
    host = (host or "").strip().lower()
    if not host or host == "localhost" or host.startswith("/"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _local_url(url):
    """Characters that URL parsers disagree on ask: Python and Go split 'a\\@b', '[::1],b'
    and 'a?b' differently, and libpq tries every host of a comma list."""
    from urllib.parse import urlsplit
    if re.search(r"[\\@,?#\s]", url.split("://", 1)[-1].split("/", 1)[0]):
        return False
    try:
        host = urlsplit(url if "://" in url else "//" + url).hostname
    except ValueError:
        return False
    return _local_host(host)  # no host at all ('postgresql:///db') is the local socket


def _authority_local(url):
    """scheme://[user@]host[:port]/...: the authority ends at the first '/', user info at the
    first '@' (as libpq reads it); a further '@' reaches _local_url, which refuses it."""
    if "://" not in url:
        return _local_url(url)
    scheme, rest = url.split("://", 1)
    # the authority also ends at '?' and '#': 'http://evil?@127.0.0.1/' is the host evil;
    # redis-cli looks for '@' in the whole URI, so one after the authority is refused too
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if re.search(r"[\\\s]", authority) or "@" in rest[len(authority):]:
        return False
    return _local_url(scheme + "://" + authority.split("@", 1)[-1])


def _pg_local(value):
    """A psql database argument: a name, a URI or 'key=value' conninfo."""
    if "://" in value:
        return "?" not in value and _authority_local(value)
    if "=" in value:
        hosts = re.findall(r"(?:^|\s)(?:host|hostaddr)\s*=\s*'?([^\s']+)", value)
        return all(_local_host(h) for hs in hosts for h in hs.split(","))
    return True


# --- SQL handed to a database client ------------------------------------------------------

# db_query runs a read inside a read-only transaction, so whatever its checks miss, the
# database refuses. A client run over ssh has no such net, and these passed the db_query
# rules while writing or locking: WITH d AS (DELETE ... RETURNING *) SELECT, EXPLAIN ANALYZE
# DELETE (Postgres runs it), SELECT * INTO t2 (CREATE TABLE AS), SELECT ... FOR UPDATE.
# The words are looked for with every quote and comment mark blanked, as in db_query, so a
# string cannot hide them; the price is that 'LIKE ''%update%''' asks.
_SQL_WRITE_WORDS = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|MERGE|UPSERT|INTO|ANALYZE|LOCK|CREATE|ALTER|DROP|TRUNCATE|RENAME|GRANT|REVOKE|"
    r"CALL|EXECUTE|PREPARE|COPY|VACUUM|REINDEX|REFRESH|CLUSTER|NOTIFY|HANDLER|LOAD)\b"
    r"|\bREPLACE\b(?!\s*\()|\bFOR\s+(?:NO\s+KEY\s+UPDATE|KEY\s+SHARE|SHARE)\b", re.I)


def _sql_read(sql):
    """The db_query rules plus the write-word check above. A backslash asks: mysql runs
    '\\!' and 'system' through a shell, psql has '\\o', '\\copy', '\\!'."""
    import security  # security imports this module through command_args
    sql = re.sub(r"\s*\\G\s*;?\s*$", "", sql)
    if "\\" in sql:
        return False
    try:
        security.validate_db_query(sql, False)
    except Exception:
        return False
    flat = security._sql_views(sql)[2]
    first = flat.split()[0].lower() if flat.split() else ""
    # SHOW cannot write, and SHOW CREATE TABLE and SHOW GRANTS are the reads it is for
    return first == "show" or not _SQL_WRITE_WORDS.search(flat)


# --- kubernetes ---------------------------------------------------------------------------

_KUBE_GLOBAL = ({"namespace", "n", "context", "kubeconfig", "cluster", "user", "request-timeout",
                 "tls-server-name", "certificate-authority"},
                {"insecure-skip-tls-verify", "match-server-version", "warnings-as-errors"})
_KUBE_SUB = {
    "get": ({"selector", "l", "field-selector", "output", "o", "sort-by", "template", "label-columns", "L",
             "chunk-size", "filename", "f", "kustomize", "k", "subresource", "raw"},
            {"all-namespaces", "A", "show-labels", "no-headers", "ignore-not-found", "show-kind",
             "show-managed-fields", "recursive", "R", "watch", "w", "watch-only", "output-watch-events",
             "allow-missing-template-keys"}),
    "describe": ({"selector", "l", "filename", "f", "kustomize", "k", "chunk-size"},
                 {"all-namespaces", "A", "show-events", "recursive", "R"}),
    "logs": ({"container", "c", "tail", "since", "since-time", "limit-bytes", "max-log-requests", "selector",
              "l", "pod-running-timeout"},
             {"all-containers", "previous", "p", "timestamps", "prefix", "ignore-errors", "follow", "f",
              "all-pods"}),
    "top": ({"selector", "l", "sort-by", "field-selector"},
            {"all-namespaces", "A", "containers", "no-headers", "use-protocol-buffers", "sum", "show-capacity"}),
    "events": ({"for", "types", "output", "o", "chunk-size"}, {"all-namespaces", "A", "watch", "w", "no-headers"}),
    "explain": ({"api-version", "output", "o"}, {"recursive"}),
    "version": ({"output", "o"}, {"client", "short"}),
    "api-resources": ({"api-group", "output", "o", "sort-by", "verbs", "categories"},
                      {"namespaced", "no-headers", "cached"}),
    "api-versions": ((), ()),
    "cluster-info": ((), ()),
    "config": ({"output", "o", "template"}, {"minify", "flatten", "raw", "no-headers"}),
    "auth": ({"subresource", "output", "o"}, {"all-namespaces", "A", "list", "quiet", "q", "no-headers"}),
    "rollout": ({"revision", "timeout", "filename", "f", "selector", "l", "output", "o", "template"},
                {"watch", "w", "recursive", "R"}),
    "diff": ({"filename", "f", "kustomize", "k", "selector", "l", "field-manager", "concurrency"},
             {"recursive", "R", "server-side", "force-conflicts", "show-managed-fields"}),
}


def kubectl(t):
    def spec(words):
        v, f = _KUBE_SUB.get(words[0], ((), ())) if words else ((), ())
        return _KUBE_GLOBAL[0] | set(v), _KUBE_GLOBAL[1] | set(f)
    parsed = _parse(t, spec)
    if not parsed or not parsed[0] or parsed[0][0] not in _KUBE_SUB:
        return ASK
    words, opts = parsed
    sub, rest = words[0], words[1:]
    first = rest[0] if rest else ""
    if sub == "logs" and _has(opts, "follow", "f"):
        return ASK
    if sub in ("get", "events") and _has(opts, "watch", "w", "watch-only"):
        return ASK
    if sub == "cluster-info" and rest:
        return ASK  # 'dump' writes a directory or floods the output with every log
    if sub == "config":
        if first not in ("view", "get-contexts", "current-context", "get-clusters", "get-users"):
            return ASK
        # --flatten inlines the client key and token files into the output
        return SECRET if _has(opts, "raw", "flatten") else READ
    if sub == "auth" and first not in ("can-i", "whoami"):
        return ASK
    if sub == "rollout" and first not in ("status", "history"):
        return ASK
    if sub == "top" and first not in ("node", "nodes", "no", "pod", "pods", "po"):
        return ASK
    if sub == "get":
        if _has(opts, "raw"):
            return SECRET
        # only the table forms show names alone; yaml, json, jsonpath, template, templatefile,
        # custom-columns and whatever kubectl adds next show the data
        structured = (_val(opts, "output", "o") or "") not in ("", "wide", "name") or _has(opts, "template")
        named_secret = any("secret" in w.lower() for w in rest)
        if structured and (named_secret or _has(opts, "filename", "f", "kustomize", "k")):
            return SECRET  # a table shows names; yaml, json and templates show the data
    return READ


_HELM_VALUES = {"values", "f", "set", "set-string", "set-file", "set-json", "set-literal"}
_HELM_GLOBAL = ({"kube-context", "kubeconfig", "namespace", "n", "registry-config", "repository-config",
                 "repository-cache", "burst-limit", "qps"}, {"debug"})
_HELM_SUB = {
    "list": ({"output", "o", "filter", "f", "max", "m", "offset", "selector", "l", "time-format"},
             {"all-namespaces", "A", "short", "q", "date", "d", "reverse", "r", "deployed", "failed", "pending",
              "superseded", "uninstalled", "uninstalling", "all", "a", "no-headers"}),
    "status": ({"output", "o", "revision"}, {"show-desc", "show-resources"}),
    "history": ({"output", "o", "max"}, ()),
    "show": ({"version", "repo", "ca-file", "cert-file", "key-file", "keyring", "jsonpath"},
             {"devel", "verify", "insecure-skip-tls-verify", "plain-http"}),
    "get": ({"revision", "output", "o", "template"}, {"all", "a"}),
    "version": ({"template"}, {"short", "client", "c"}),
    "env": ((), ()),
    "repo": ({"output", "o"}, ()),
    "search": ({"output", "o", "version", "max-col-width", "endpoint"},
               {"regexp", "r", "devel", "versions", "l", "list-repo-url", "fail-on-no-result"}),
    "dependency": ({"max-col-width"}, ()),
    "lint": (_HELM_VALUES | {"kube-version"}, {"strict", "quiet", "with-subcharts"}),
    # not listed, so they ask: --output-dir writes files, --post-renderer runs a program,
    # --dependency-update downloads into charts/
    "template": (_HELM_VALUES | {"kube-version", "api-versions", "show-only", "s", "name-template", "version",
                                 "repo", "ca-file", "cert-file", "key-file", "keyring", "description", "labels"},
                 {"include-crds", "skip-crds", "skip-tests", "validate", "is-upgrade", "devel", "verify",
                  "generate-name", "g", "release-name", "insecure-skip-tls-verify", "plain-http",
                  "disable-openapi-validation"}),
}
_HELM_ALIAS = {"ls": "list", "hist": "history", "inspect": "show", "dep": "dependency"}


def helm(t):
    def spec(words):
        v, f = _HELM_SUB.get(_HELM_ALIAS.get(words[0], words[0]), ((), ())) if words else ((), ())
        return _HELM_GLOBAL[0] | set(v), _HELM_GLOBAL[1] | set(f)
    parsed = _parse(t, spec)
    if not parsed or not parsed[0]:
        return ASK
    words, opts = parsed
    sub = _HELM_ALIAS.get(words[0], words[0])
    first = words[1] if len(words) > 1 else ""
    if sub not in _HELM_SUB:
        return ASK
    if sub == "status" and (_val(opts, "output", "o") or "table") != "table":
        return SECRET  # the release object: user values and the rendered manifest
    if sub == "show" and first not in ("chart", "values", "readme", "crds", "all"):
        return ASK
    if sub == "get":
        if first in ("notes", "hooks", "metadata"):
            return READ
        # user values hold passwords; the manifest holds the rendered Secret objects
        return SECRET if first in ("values", "manifest", "all") else ASK
    if sub == "repo" and first not in ("list", "ls"):
        return ASK
    if sub == "search" and first not in ("repo", "hub"):
        return ASK
    if sub == "dependency" and first not in ("list", "ls"):
        return ASK
    return READ


# --server is not listed: the token of the configured context would go to that address
_ARGO_SPEC = _fixed(
    {"grpc-web-root-path", "config", "argocd-context", "port-forward-namespace", "logformat",
     "loglevel", "kube-context", "output", "o", "selector", "l", "project", "p", "repo", "r", "cluster",
     "app-namespace", "N", "revision", "local", "local-repo-root", "source"},
    {"grpc-web", "insecure", "plaintext", "port-forward", "core", "show-operation", "show-params", "refresh",
     "hard-refresh", "exit-code", "orphaned", "server-side-generate", "client", "short"})


def argocd(t):
    parsed = _parse(t, _ARGO_SPEC)
    if not parsed or not parsed[0]:
        return ASK
    words, opts = parsed
    sub, first = words[0], (words[1] if len(words) > 1 else "")
    if _has(opts, "refresh", "hard-refresh"):
        return ASK  # makes the server refresh the application
    if sub == "version":
        return READ
    if sub == "app":
        if first in ("list", "get", "history", "resources", "diff"):
            return READ  # Argo masks Secret data in diffs
        return SECRET if first == "manifests" else ASK
    allowed = {"proj": ("list", "get"), "repo": ("list",), "cluster": ("list",), "account": ("get-user-info",)}
    return READ if first in allowed.get(sub, ()) else ASK


# --- infrastructure as code ---------------------------------------------------------------

_TF_SUB = {
    "version": ((), {"json"}),
    "validate": ({"test-directory"}, {"json", "no-color", "no-tests"}),
    "fmt": ((), {"check", "diff", "recursive", "no-color", "write", "list"}),
    "providers": ((), {"json"}),
    "state": ({"state", "id"}, ()),
    "graph": ({"type", "plan", "module-depth"}, {"draw-cycles"}),
    "workspace": ((), ()),
    "output": ({"state"}, {"json", "raw", "no-color"}),
    "show": ((), {"json", "no-color"}),
}


def terraform(t):
    """terraform and tofu. plan asks: it runs the providers and any data "external" program
    from the repository, takes the state lock, and often outlasts the timeout."""
    i = 1
    while i < len(t) and t[i].startswith("-"):
        if t[i].startswith("-chdir="):
            i += 1
        elif t[i] in ("-version", "--version", "-v") and i == len(t) - 1:
            return READ
        else:
            return ASK
    if i >= len(t) or t[i] not in _TF_SUB:
        return ASK
    sub = t[i]
    parsed = _parse(t, _fixed(*_TF_SUB[sub]), start=i + 1, style="go")
    if not parsed:
        return ASK
    words, opts = parsed
    first = words[0] if words else ""
    if sub == "fmt":
        # without -check fmt rewrites the files; '-write false' is a flag and a directory
        return READ if _on(opts, "check") or _false(opts, "write") else ASK
    if sub == "providers":
        return READ if not words or words == ["schema"] else ASK  # 'lock' and 'mirror' write
    if sub == "state":
        if first == "list":
            return READ
        return SECRET if first in ("show", "pull") else ASK
    if sub == "workspace":
        return READ if first in ("list", "show") else ASK
    if sub in ("output", "show"):
        return SECRET  # -json and named outputs print sensitive values unmasked
    return READ


# Not listed, so they ask: -i (an executable inventory file is run with --list, and a host
# list 'evil,' would get a password from group_vars), --vault-password-file and
# --vault-id (an executable password file is run), --module-path and --playbook-dir (load
# plugin code). Reads use the configured inventory and paths.
_ANSIBLE_CONN = {"limit", "l", "forks", "f", "user", "u", "timeout", "T", "connection", "c", "private-key",
                 "key-file"}


def ansible(t):
    """Only --list-hosts and the ping and setup modules: without -m ansible runs 'command'
    with -a. -b, -e and other modules ask (-e can set ansible_ssh_common_args)."""
    parsed = _parse(t, _fixed(_ANSIBLE_CONN | {"module-name", "m", "args", "a"},
                              {"list-hosts", "one-line", "o", "verbose", "v", "version"}))
    if not parsed:
        return ASK
    words, opts = parsed
    if _has(opts, "version") and not words:
        return READ
    if len(words) != 1:
        return ASK
    if _has(opts, "list-hosts"):
        return READ
    module = (_val(opts, "module-name", "m") or "").replace("ansible.builtin.", "")
    args = " ".join(_vals(opts, "args", "a"))
    if module == "ping":
        return READ if not args else ASK
    # setup runs the executable .fact files under fact_path: only the selection arguments
    if module == "setup" and all(re.fullmatch(r"(filter|gather_subset|gather_timeout)=\S+", a)
                                 for a in args.split()):
        return READ
    return ASK


def ansible_inventory(t):
    parsed = _parse(t, _fixed({"host", "limit", "l"},
                              {"graph", "list", "vars", "yaml", "y", "toml", "export", "verbose", "v"}))
    if not parsed:
        return ASK  # --output writes the inventory to a file
    words, opts = parsed
    if _has(opts, "list", "host", "vars"):
        return SECRET  # hostvars carry ansible_become_password and the like from group_vars
    return READ if _has(opts, "graph") else ASK


def ansible_doc(t):
    parsed = _parse(t, _fixed({"type", "t"},
                              {"list", "l", "list_files", "F", "json", "j", "snippet", "s", "metadata-dump",
                               "verbose", "v", "version", "no-fail-on-errors"}))
    return READ if parsed else ASK


def ansible_config(t):
    parsed = _parse(t, _fixed({"config", "c", "type", "t", "format", "f"},
                              {"only-changed", "changed-only", "verbose", "v", "version"}))
    if not parsed:
        return ASK
    words, opts = parsed
    if not words:
        return READ if _has(opts, "version") else ASK
    return READ if words[0] in ("dump", "list", "view", "validate") else ASK


def ansible_playbook(t):
    """Listing and syntax modes only. --check is not a read: a task with check_mode: false
    runs for real, and --diff prints rendered templates with their passwords."""
    parsed = _parse(t, _fixed(_ANSIBLE_CONN | {"tags", "t", "skip-tags"},
                              {"syntax-check", "list-hosts", "list-tasks", "list-tags", "verbose", "v",
                               "version"}))
    if not parsed:
        return ASK
    _, opts = parsed
    return READ if _has(opts, "syntax-check", "list-hosts", "list-tasks", "list-tags", "version") else ASK


def ansible_galaxy(t):
    parsed = _parse(t, _fixed({"roles-path", "p", "collections-path", "format"}, {"verbose", "v", "version"}))
    if not parsed:
        return ASK
    words, _ = parsed
    return READ if words in (["list"], ["collection", "list"], ["role", "list"]) else ASK


def ansible_vault(t):
    parsed = _parse(t, _fixed({"vault-id", "vault-password-file", "output"}, {"verbose", "v"}))
    if not parsed or not parsed[0]:
        return ASK
    words, opts = parsed
    if words[0] == "view":
        return SECRET
    if words[0] == "decrypt" and _vals(opts, "output") == ["-"]:
        return SECRET
    return ASK


def packer(t):
    if t[1:] in (["version"], ["-v"], ["--version"]):
        return READ
    if len(t) < 2:
        return ASK
    sub = t[1]
    specs = {
        # -evaluate-datasources is not listed: an external datasource plugin runs programs
        "validate": ({"var", "var-file", "only", "except"},
                     {"syntax-only", "no-warn-undeclared-var", "machine-readable"}),
        "inspect": ((), {"machine-readable"}),
        "fmt": ((), {"check", "diff", "recursive", "write"}),
        "version": ((), {"machine-readable"}),
    }
    if sub not in specs:
        return ASK
    parsed = _parse(t, _fixed(*specs[sub]), start=2, style="go")
    if not parsed:
        return ASK
    _, opts = parsed
    if sub == "fmt":
        return READ if _on(opts, "check") or _false(opts, "write") else ASK
    return READ


# --- containers ---------------------------------------------------------------------------

_PODMAN_TWO = {"ps", "images", "logs", "inspect", "top", "port", "diff", "version", "info", "stats"}
_PODMAN_THREE = {
    "container": {"ls", "list", "ps", "inspect", "logs", "top", "port", "diff", "stats"},
    "image": {"ls", "list", "inspect", "history", "tree"},
    "network": {"ls", "list", "inspect"},
    "volume": {"ls", "list", "inspect"},
    "pod": {"ps", "ls", "list", "inspect", "top", "stats"},
    "secret": {"ls", "list", "inspect"},
    "system": {"df", "info"},
}


# podman takes its global options after the subcommand too ('podman ps --url ...')
_PODMAN_GLOBALS = {"--url", "--connection", "-c", "--identity", "--remote", "-r", "--runtime", "--conmon",
                   "--module", "--root", "--runroot", "--hooks-dir", "--network-cmd-path", "--storage-driver",
                   "--storage-opt", "--tmpdir", "--volumepath", "--imagestore", "--cgroup-manager",
                   "--events-backend", "--network-config-dir", "--ssh", "--config", "--runtime-flag"}


def podman(t):
    """The read subcommands docker already has, with docker's rule that the flags of a read
    subcommand are not parsed; follow, streaming stats, --showsecret and the global options
    that pick another host, runtime or storage are looked for."""
    if len(t) < 2 or any(a.split("=", 1)[0] in _PODMAN_GLOBALS for a in t[1:]):
        return ASK
    sub = t[1]
    if sub in _PODMAN_TWO:
        action, args = sub, t[2:]
    elif sub in _PODMAN_THREE and len(t) > 2 and t[2] in _PODMAN_THREE[sub]:
        action, args = t[2], t[3:]
    else:
        return ASK
    if action == "logs" and any(a.startswith("--follow") or (a.startswith("-") and not a.startswith("--")
                                                              and "f" in a) for a in args):
        return ASK
    if action == "stats" and "--no-stream" not in args:
        return ASK
    if sub == "secret" and any(a.split("=", 1)[0] == "--showsecret" for a in args):
        return SECRET
    return READ


# --- monitoring ---------------------------------------------------------------------------

# --http.config.file is not listed: its credentials would go to the server named in the command
_PROMTOOL_SPEC = _fixed(
    {"lint", "url", "start", "end", "step", "time", "match", "format", "o", "limit"},
    {"syntax-only", "lint-fatal", "agent", "extended", "ignore-unknown-fields", "human-readable", "r"})


def promtool(t):
    parsed = _parse(t, _PROMTOOL_SPEC)
    if not parsed or not parsed[0]:
        return ASK
    words = parsed[0]
    first = words[1] if len(words) > 1 else ""
    reads = {"check": ("config", "rules", "metrics", "web-config", "healthy", "ready"),
             "query": ("instant", "range", "series", "labels"),
             "test": ("rules",),
             "tsdb": ("list", "analyze")}
    return READ if first in reads.get(words[0], ()) else ASK


_AMTOOL_SPEC = _fixed(
    {"alertmanager.url", "output", "o", "timeout", "receiver", "within", "verify.receivers", "config.file"},
    {"verbose", "expired", "quiet", "q", "silenced", "inhibited", "unprocessed", "active", "tree"})


def amtool(t):
    """config show passes: Alertmanager replaces Secret fields with <secret> itself (fields
    that are not of that type, such as a password inside proxy_url, are shown). The URL must
    be this machine: amtool's own config can carry http credentials for it."""
    parsed = _parse(t, _AMTOOL_SPEC)
    if not parsed or not parsed[0]:
        return ASK
    words, opts = parsed
    if not all(_local_url(u) for u in _vals(opts, "alertmanager.url")):
        return ASK
    sub, first = words[0], (words[1] if len(words) > 1 else "")
    if sub in ("alert", "silence"):
        return READ if not first or first == "query" or "=" in first or "~" in first else ASK
    if sub == "config":
        if not first or first == "show":
            return READ
        third = words[2] if len(words) > 2 else ""
        return READ if first == "routes" and third in ("", "show", "test") else ASK
    if sub == "cluster":
        return READ if first in ("", "show") else ASK
    return READ if sub == "check-config" else ASK


_LOGCLI_SPEC = _fixed(
    {"addr", "org-id", "ca-cert", "cert", "key", "tls-server-name", "limit", "since", "from", "to", "step",
     "interval", "batch", "output", "o", "timezone", "z", "include-label", "exclude-label", "labels-length",
     "query-timeout", "retries"},
    {"quiet", "q", "stats", "no-labels", "forward", "tls-skip-verify", "colored-output"})


def logcli(t):
    """--tail/-f hang; --password and --bearer-token put a secret into the command;
    --password-file and --bearer-token-file send a local file to --addr; --parallel-* and
    --part-path-prefix write part files. --addr must be this machine: LOKI_PASSWORD from the
    environment goes wherever it points."""
    parsed = _parse(t, _LOGCLI_SPEC)
    if not parsed or not parsed[0]:
        return ASK
    words, opts = parsed
    if not all(_local_url(u) for u in _vals(opts, "addr")):
        return ASK
    return READ if words[0] in ("query", "instant-query", "labels", "series", "stats", "volume",
                                "volume_range", "detected-fields") else ASK


def haproxy(t):
    """Version and config check only; any other form starts an instance."""
    i, check, version = 1, False, False
    while i < len(t):
        tok = t[i]
        if tok == "-f" and i + 1 < len(t):
            i += 2
            continue
        if tok == "-c":
            check = True
        elif tok in ("-v", "-vv"):
            version = True
        elif tok not in ("-q", "-V"):
            return ASK
        i += 1
    return READ if check or (version and "-f" not in t) else ASK


# --- secrets and scanners -----------------------------------------------------------------

_VAULT_SPEC = _fixed(
    {"namespace", "ns", "format", "field", "mount", "ca-cert", "ca-path", "client-cert", "client-key",
     "tls-server-name", "version"},
    {"detailed", "tls-skip-verify", "non-interactive", "output-policy"})


def vault(t):
    # Not listed: -output-curl-string prints the token, -wrap-ttl mints one, -address would
    # send the token from ~/.vault-token to another server (VAULT_ADDR is configuration)
    parsed = _parse(t, _VAULT_SPEC, style="go")
    if not parsed or not parsed[0]:
        return ASK
    words = parsed[0]
    path = tuple(words[:3])
    reads = {("status",), ("version",), ("secrets", "list"), ("auth", "list"), ("audit", "list"),
             ("plugin", "list"), ("policy", "list"), ("policy", "read"), ("kv", "list"),
             ("kv", "metadata", "get"), ("token", "capabilities")}
    secrets = {("kv", "get"), ("read",), ("token", "lookup"), ("print", "token")}
    for n in (3, 2, 1):
        if path[:n] in reads:
            return READ
        if path[:n] in secrets:
            return SECRET  # token lookup: its 'id' field is the token itself
    return ASK


def sops(t):
    if t[1:] in (["--version"], ["-v"]):
        return READ
    parsed = _parse(t, _fixed({"input-type", "output-type", "extract", "config"},
                              {"decrypt", "d", "ignore-mac", "verbose"}))
    if not parsed:
        return ASK  # --output, -i, encrypt, exec-env, exec-file
    words, opts = parsed
    if words and words[0] == "filestatus":
        return READ
    if _has(opts, "decrypt", "d") or (words and words[0] == "decrypt"):
        return SECRET
    return ASK


_TRIVY_SPEC = _fixed(
    {"format", "f", "severity", "s", "scanners", "exit-code", "timeout", "skip-dirs", "skip-files",
     "ignorefile", "input", "template", "t", "vuln-type", "pkg-types", "platform", "image-src",
     "ignore-policy", "secret-config", "db-repository", "java-db-repository", "detection-priority",
     "misconfig-scanners", "file-patterns", "tf-vars", "branch", "commit", "tag", "sbom-sources",
     "exit-on-eol", "ignore-status"},
    {"quiet", "q", "no-progress", "skip-db-update", "skip-java-db-update", "skip-check-update",
     "offline-scan", "ignore-unfixed", "list-all-pkgs", "include-dev-deps", "insecure", "debug", "d",
     "dependency-tree"})


def trivy(t):
    """Scans print found secrets masked. -o writes a file, --cache-dir puts the database
    wherever it names; server and client run a service; k8s deploys node-collector jobs."""
    parsed = _parse(t, _TRIVY_SPEC)
    if not parsed or not parsed[0]:
        return ASK
    return READ if parsed[0][0] in ("image", "i", "filesystem", "fs", "config", "conf", "repository", "repo",
                                     "rootfs", "sbom", "vm", "version") else ASK


_GITLEAKS_SPEC = _fixed(
    {"source", "s", "config", "c", "report-format", "f", "report-template", "baseline-path", "b",
     "gitleaks-ignore-path", "i", "log-level", "l", "max-target-megabytes", "max-decode-depth",
     "max-archive-depth", "enable-rule", "timeout", "exit-code"},
    {"no-git", "verbose", "v", "no-banner", "no-color", "staged", "pre-commit", "follow-symlinks",
     "ignore-gitleaks-allow", "redact"})


def gitleaks(t):
    # --report-path writes a file; --log-opts goes to git log, where --output writes one
    parsed = _parse(t, _GITLEAKS_SPEC)
    if not parsed or not parsed[0]:
        return ASK
    words, opts = parsed
    if words[0] == "version":
        return READ
    if words[0] not in ("detect", "dir", "directory", "git", "protect", "stdin"):
        return ASK
    # --redact is a percentage: --redact=0 prints the secret whole, --redact=20 most of it
    return READ if _has(opts, "redact") and _vals(opts, "redact") in ([], ["100"]) else SECRET


_CSCLI_SPEC = _fixed(
    {"output", "o", "config", "c", "color", "ip", "i", "range", "r", "scope", "value", "type", "t", "origin",
     "scenario", "s", "limit", "l", "until", "since", "file", "f", "log", "labels"},
    {"debug", "info", "warning", "error", "trace", "all", "a", "contained", "machine", "m", "no-simu",
     "details", "d", "no-unit", "verbose", "v", "only-successful-parsers", "failures", "diff"})
_CSCLI_ITEMS = {"collections", "parsers", "scenarios", "postoverflows", "contexts", "appsec-configs",
                "appsec-rules"}


def cscli(t):
    # not listed: 'explain --crowdsec PATH' runs another binary, '--dsn journalctl://filters=...'
    # hands its filters to journalctl as options (--vacuum-time deletes the journal)
    parsed = _parse(t, _CSCLI_SPEC)
    if not parsed or not parsed[0]:
        return ASK
    words = parsed[0]
    sub, first = words[0], (words[1] if len(words) > 1 else "")
    if sub in ("version", "explain"):
        return READ
    if sub == "metrics":
        return READ if first in ("", "show", "list") else ASK
    if sub == "config":
        return SECRET if first in ("show", "show-yaml") else ASK  # can include database credentials
    reads = {"decisions": ("list", "ls"), "alerts": ("list", "ls", "inspect"), "bouncers": ("list", "ls"),
             "machines": ("list", "ls"), "hub": ("list",), "lapi": ("status",), "capi": ("status",),
             "simulation": ("status",), "console": ("status",)}
    if sub in _CSCLI_ITEMS:
        return READ if first in ("list", "ls", "inspect") else ASK
    return READ if first in reads.get(sub, ()) else ASK


def fail2ban_client(t):
    """Options come before the command. -i is interactive, -b/-f start the server,
    --logtarget names a file to write."""
    i = 1
    flags = {"-q", "-v", "-h", "--help", "-V", "--version", "-t", "--test", "-d", "--dp", "--dump-pretty"}
    values = {"-c", "-s", "-p", "--timeout"}
    seen = set()
    while i < len(t) and t[i].startswith("-"):
        tok = t[i]
        if tok in values:
            i += 2
            continue
        if tok not in flags and not re.fullmatch(r"-[vq]+", tok):
            return ASK
        seen.add(tok)
        i += 1
    words = t[i:]
    if not words:
        return READ if seen & (flags - {"-q", "-v"}) else ASK
    return READ if words[0] in ("status", "get", "ping", "version", "banned") else ASK


def lynis(t):
    """'audit system' writes /var/log/lynis*, runs hundreds of commands as root and takes
    longer than the timeout; 'show' only prints."""
    if t[1:] in (["--version"], ["-V"]):
        return READ
    if len(t) > 1 and t[1] == "show":
        return READ if all(not a.startswith("-") or a in ("--brief", "--nobrief", "--no-colors", "--nocolors")
                           for a in t[2:]) else ASK
    return ASK


# --- backups ------------------------------------------------------------------------------

# Not listed: -o/--option ('-o sftp.command=...' and 'rclone.program' run a program),
# --cache-dir (writes the cache wherever it names) and --repository-file (a repository
# location the check cannot see, where the REST or S3 credentials would go)
_RESTIC_SPEC = _fixed(
    {"repo", "r", "password-file", "p", "key-hint", "limit-download",
     "limit-upload", "tls-client-cert", "cacert", "pack-size", "compression", "retry-lock",
     "host", "H", "tag", "path", "group-by", "g", "latest", "snapshot", "s", "oldest", "O", "newest", "N",
     "mode", "archive", "a"},
    {"no-cache", "no-lock", "quiet", "q", "verbose", "v", "json", "insecure-tls", "no-extra-verify", "compact",
     "c", "long", "l", "recursive", "human-readable", "ncdu", "reverse", "ignore-case", "i", "show-pack-id",
     "pack", "blob", "tree", "metadata", "with-cache"})


def restic(t):
    """Reads take a non-exclusive lock in the repository, which is how restic reads.
    Not listed: --password-command runs a program, check --read-data reads the whole
    repository, dump --target writes."""
    parsed = _parse(t, _RESTIC_SPEC)
    if not parsed or not parsed[0]:
        return ASK
    words, opts = parsed
    # an s3: repository on another host would get requests signed with the session token
    for repo in _vals(opts, "repo", "r"):
        if repo.startswith("rest:") and not _authority_local(repo[5:]):
            return ASK  # RESTIC_REST_USERNAME and _PASSWORD from the environment would go there
        if repo.startswith("s3:"):
            host = repo[3:].split("://", 1)[-1].split("/", 1)[0].lower()
            host = host.rsplit(":", 1)[0] if re.fullmatch(r"[a-z0-9.-]+:\d+", host) else host
            if not re.fullmatch(r"[a-z0-9.-]+", host) or not (
                    host.endswith(".amazonaws.com") or host == "amazonaws.com" or _local_host(host)):
                return ASK
    sub, first = words[0], (words[1] if len(words) > 1 else "")
    if sub in ("snapshots", "ls", "find", "diff", "stats", "check", "version"):
        return READ
    if sub == "key":
        return READ if first == "list" else ASK
    if sub == "cat":
        if first == "masterkey":
            return SECRET
        return READ if first in ("config", "index", "snapshot", "key", "pack", "blob", "tree", "lock") else ASK
    if sub == "dump":
        return SECRET  # any file from the backup, /etc/shadow and keys included
    return ASK


_BORG_COMMON = ({"lock-wait", "umask", "remote-ratelimit", "upload-ratelimit", "upload-buffer", "debug-topic"},
                {"info", "v", "verbose", "debug", "critical", "error", "warning", "progress", "p", "log-json",
                 "show-version", "show-rc", "bypass-lock", "iec"})
_BORG_SUB = {
    "list": ({"format", "last", "first", "sort-by", "prefix", "P", "glob-archives", "a", "match-archives",
              "pattern", "patterns-from", "exclude", "e", "exclude-from"},
             {"short", "json", "json-lines", "consider-checkpoints"}),
    "info": ({"last", "first", "sort-by", "glob-archives", "a", "prefix", "P"}, {"json"}),
    "check": ({"max-duration", "last", "first", "glob-archives", "a", "prefix", "P"},
              {"repository-only", "archives-only"}),
    "diff": ({"exclude", "e", "exclude-from", "pattern", "patterns-from"},
             {"numeric-owner", "numeric-ids", "same-chunker-params", "sort", "json-lines", "content-only"}),
    "key": ((), {"paper"}),
    "extract": ({"exclude", "e", "exclude-from", "pattern", "patterns-from", "strip-components"},
                {"stdout", "dry-run", "n", "list", "numeric-owner", "numeric-ids"}),
}


def borg(t):
    """--rsh and --remote-path name programs to run, BORG_PASSCOMMAND too (an assignment
    before the command asks anyway); check --repair and --verify-data are not listed."""
    if t[1:] in (["--version"], ["-V"]):
        return READ

    def spec(words):
        v, f = _BORG_SUB.get(words[0], ((), ())) if words else ((), ())
        return _BORG_COMMON[0] | set(v), _BORG_COMMON[1] | set(f)
    parsed = _parse(t, spec)
    if not parsed or not parsed[0] or parsed[0][0] not in _BORG_SUB:
        return ASK
    words, opts = parsed
    sub = words[0]
    if sub == "key":
        # 'borg key export REPO' prints the key; with a second path it writes a file
        return SECRET if len(words) == 3 and words[1] == "export" else ASK
    if sub == "extract":
        if _has(opts, "stdout"):
            return SECRET
        return READ if _has(opts, "dry-run", "n") else ASK
    return READ


_VELERO_SPEC = _fixed(
    {"namespace", "n", "kubeconfig", "kubecontext", "features", "output", "o", "selector", "l",
     "label-columns", "L", "timeout", "cacert"},
    {"show-labels", "details", "insecure-skip-tls-verify", "client-only"})
_VELERO_KINDS = {"backup", "backups", "restore", "restores", "schedule", "schedules", "backup-location",
                 "backup-locations", "snapshot-location", "snapshot-locations", "plugin", "plugins",
                 "backup-repository", "backup-repositories"}


def velero(t):
    parsed = _parse(t, _VELERO_SPEC)
    if not parsed or not parsed[0]:
        return ASK
    words = parsed[0]
    sub, first = words[0], (words[1] if len(words) > 1 else "")
    if sub == "version":
        return READ
    if sub in ("get", "describe"):
        return READ if first in _VELERO_KINDS else ASK
    if sub in ("backup", "restore", "schedule", "backup-location", "snapshot-location", "plugin"):
        return READ if first in ("get", "describe", "logs") else ASK  # 'backup download' writes
    return ASK


# --- databases and queues -----------------------------------------------------------------

# Describe meta-commands only. \de* is out: user mappings show their options, password included.
_PSQL_META = re.compile(r"\\(?:conninfo|l|d|dt|dv|dm|ds|di|dn|du|dg|dx|df|dp|dT|dD|db|dc|dC|dd|do|dy|dL|dF)"
                        r"[S+]*(?:\s+[\w.*\"$-]+)?\s*")
_PSQL_SPEC = _fixed(
    {"host", "h", "port", "p", "username", "U", "dbname", "d", "command", "c", "field-separator", "F",
     "record-separator", "R", "pset", "P"},
    {"list", "l", "version", "V", "no-align", "A", "tuples-only", "t", "expanded", "x", "quiet", "q",
     "no-psqlrc", "X", "csv", "html", "H", "echo-queries", "e", "echo-all", "a", "echo-errors", "b",
     "echo-hidden", "E", "no-password", "w", "single-transaction", "1", "field-separator-zero", "z",
     "record-separator-zero", "0", "no-readline", "n"})


def psql(t):
    """psql -c with the SQL rule of db_query, run on the server because client databases
    listen on localhost. -v/--set are not listed: psql substitutes ':var' into the query
    after we have read it. -f, -o and -L read or write files."""
    parsed = _parse(t, _PSQL_SPEC)
    if not parsed or len(parsed[0]) > 2:
        return ASK
    words, opts = parsed
    # another host would get the password from ~/.pgpass or PGPASSWORD
    if not all(_local_host(h) for v in _vals(opts, "host", "h") for h in v.split(",")):
        return ASK
    if not all(_pg_local(v) for v in _vals(opts, "dbname", "d") + words):
        return ASK
    commands = _vals(opts, "command", "c")
    if commands:
        return READ if all(_PSQL_META.fullmatch(c) if c.lstrip().startswith("\\") else _sql_read(c)
                           for c in commands) else ASK
    return READ if _has(opts, "list", "l", "version", "V") else ASK


_MYSQL_LONG_VALUES = {"user", "host", "port", "socket", "database", "default-character-set", "defaults-file",
                      "defaults-extra-file", "protocol", "connect-timeout", "ssl-ca", "ssl-cert", "ssl-key",
                      "ssl-mode", "execute"}
_MYSQL_LONG_FLAGS = {"skip-column-names", "batch", "silent", "table", "vertical", "no-auto-rehash", "raw",
                     "no-defaults", "unbuffered", "quick", "column-names", "line-numbers", "skip-line-numbers",
                     "compress", "verbose", "version", "xml", "html", "ssl"}


def mysql(t):
    """mysql and mariadb: -e with the SQL rule of db_query. A password given as -pX or
    --password=X is masked in the audit log; a bare -p or --password prompts and hangs.
    Not listed: --init-command runs SQL, --tee writes, --pager runs a program,
    --local-infile, --plugin-dir and --default-auth load files or plugins. -h must be this
    machine: a server elsewhere would get the password from ~/.my.cnf (over TLS, in clear)."""
    statements, version, hosts = [], False, []
    i = 1
    while i < len(t):
        tok = t[i]
        if tok.startswith("--"):
            name, eq, val = tok[2:].partition("=")
            if name == "password":
                if not eq:
                    return ASK
            elif name in _MYSQL_LONG_VALUES:
                if not eq:
                    if i + 1 >= len(t):
                        return ASK
                    i += 1
                    val = t[i]
                if name == "execute":
                    statements.append(val)
                if name == "host":
                    hosts.append(val)
            elif name in _MYSQL_LONG_FLAGS:
                version = version or name == "version"
            else:
                return ASK
        elif tok.startswith("-") and len(tok) > 1:
            j = 1
            while j < len(tok):
                ch = tok[j]
                if ch == "p":
                    if j + 1 == len(tok):
                        return ASK
                    break
                if ch in "uhPSDe":
                    val = tok[j + 1:]
                    if not val:
                        if i + 1 >= len(t):
                            return ASK
                        i += 1
                        val = t[i]
                    if ch == "e":
                        statements.append(val)
                    if ch == "h":
                        hosts.append(val)
                    break
                if ch not in "NBstEArnqXHCvV":
                    return ASK
                version = version or ch == "V"
                j += 1
        i += 1
    if not all(_local_host(h) for h in hosts):
        return ASK
    if statements:
        return READ if all(_sql_read(s) for s in statements) else ASK
    return READ if version else ASK


_REDIS_VALUES = {"-h", "-p", "-s", "-a", "-u", "-n", "--user", "--pass", "--cacert", "--cacertdir", "--cert",
                 "--key", "--sni", "--tls-ciphers", "--tls-ciphersuites", "-d", "-D", "--pattern", "--count",
                 "--quoted-pattern", "--memkeys-samples"}
_REDIS_FLAGS = {"--tls", "--insecure", "--no-auth-warning", "--raw", "--no-raw", "--csv", "--json",
                "--quoted-json", "-c", "-e", "-2", "-3", "--scan", "--bigkeys", "--memkeys", "--hotkeys",
                "--keystats"}
_REDIS_READ = {"PING", "INFO", "DBSIZE", "TIME", "LASTSAVE", "ROLE", "TYPE", "TTL", "PTTL", "EXISTS",
               "STRLEN", "LLEN", "HLEN", "SCARD", "ZCARD", "XLEN", "SCAN", "HSCAN", "SSCAN", "ZSCAN", "GET",
               "MGET", "HGET", "HMGET", "HGETALL", "HKEYS", "HVALS", "HEXISTS", "LRANGE", "LINDEX", "SMEMBERS",
               "SISMEMBER", "ZRANGE", "ZRANGEBYSCORE", "ZREVRANGE", "ZSCORE", "ZRANK", "XRANGE", "XREVRANGE",
               "GETRANGE", "BITCOUNT", "PFCOUNT", "RANDOMKEY", "ECHO"}
_REDIS_SUB = {"CONFIG": {"GET"}, "SLOWLOG": {"GET", "LEN"}, "LATENCY": {"LATEST", "DOCTOR", "HISTORY", "HISTOGRAM"},
              "MEMORY": {"STATS", "DOCTOR", "USAGE", "MALLOC-STATS"}, "CLIENT": {"LIST", "INFO", "GETNAME", "ID"},
              "CLUSTER": {"INFO", "NODES", "SLOTS", "SHARDS", "MYID"}, "COMMAND": {"COUNT", "INFO", "DOCS", "LIST"},
              "OBJECT": {"ENCODING", "FREQ", "IDLETIME", "REFCOUNT"}, "XINFO": {"STREAM", "GROUPS", "CONSUMERS"},
              "ACL": {"WHOAMI", "USERS", "CAT", "LOG", "LIST", "GETUSER"}, "FUNCTION": {"LIST", "STATS"},
              "MODULE": {"LIST"}}
_REDIS_SECRET_PARAMS = ("requirepass", "masterauth", "tls-key-file-pass", "tls-client-key-file-pass")


def redis_cli(t):
    """Options come before the command. KEYS blocks a large server, MONITOR and SUBSCRIBE
    hang, EVAL runs scripts that write; -r, -i, -x, --eval, --stat, --latency*, --pipe,
    --rdb and --cluster are not listed. -a and --pass pass, masked in the audit log."""
    i = 1
    scan = False
    while i < len(t) and t[i].startswith("-"):
        tok = t[i]
        if tok in _REDIS_VALUES:
            # another host would get REDISCLI_AUTH from the environment
            value = t[i + 1] if i + 1 < len(t) else ""
            if (tok == "-h" and not _local_host(value)) or (tok == "-u" and not _authority_local(value)):
                return ASK
            i += 2
            continue
        if tok not in _REDIS_FLAGS:
            return ASK
        scan = scan or tok in ("--scan", "--bigkeys", "--memkeys", "--hotkeys", "--keystats")
        i += 1
    words = t[i:]
    if not words:
        return READ if scan else ASK
    cmd = words[0].upper()
    if cmd in _REDIS_READ:
        return READ
    sub = words[1].upper() if len(words) > 1 else ""
    if sub not in _REDIS_SUB.get(cmd, ()):
        return ASK
    if cmd == "ACL" and sub in ("LIST", "GETUSER"):
        return SECRET  # password hashes
    if cmd == "CONFIG":
        # Redis globs are not Python's ('[^x]' negates there, '\' escapes): any pattern
        # character counts as possibly matching a password
        patterns = words[2:] or ["*"]
        if any(re.search(r"[*?\[\]\\]", p) or p.lower() in _REDIS_SECRET_PARAMS for p in patterns):
            return SECRET
    return READ


_RABBIT_SPEC = _fixed({"n", "node", "t", "timeout", "p", "vhost", "formatter", "N", "number"},
                      {"q", "quiet", "s", "silent", "l", "longnames", "no-table-headers", "verbose", "v",
                       "minimal", "m", "enabled", "E", "implicitly-enabled", "e"})
_RABBIT_READ = {
    "rabbitmqctl": {"status", "cluster_status", "list_queues", "list_exchanges", "list_bindings",
                    "list_connections", "list_channels", "list_consumers", "list_vhosts", "list_users",
                    "list_permissions", "list_user_permissions", "list_topic_permissions", "list_policies",
                    "list_operator_policies", "list_vhost_limits", "list_user_limits", "list_feature_flags",
                    "list_unresponsive_queues", "ping", "version", "node_health_check"},
    "rabbitmq-diagnostics": {"status", "ping", "listeners", "memory_breakdown", "alarms", "check_running",
                             "check_alarms", "check_local_alarms", "check_port_connectivity",
                             "check_port_listener", "check_protocol_listener", "check_virtual_hosts",
                             "check_if_node_is_quorum_critical", "check_if_node_is_mirror_sync_critical",
                             "check_certificate_expiration", "cluster_status", "server_version",
                             "erlang_version", "certificates", "command_line_arguments", "discover_peers",
                             "maybe_stuck", "runtime_thread_stats", "is_running", "is_booting", "log_location",
                             "log_tail", "schema_info", "tls_versions", "cipher_suites", "quorum_status"},
    "rabbitmq-plugins": {"list", "directories"},
}
# environment and report print the application config with default_pass; list_parameters
# prints federation and shovel URIs with their passwords; os_env prints the environment
_RABBIT_SECRET = {"environment", "report", "list_parameters", "list_global_parameters", "os_env"}


def rabbitmq(t):
    parsed = _parse(t, _RABBIT_SPEC)
    if not parsed or not parsed[0]:
        return ASK  # --erlang-cookie puts the cookie into the command
    cmd = parsed[0][0]
    if cmd in _RABBIT_READ.get(t[0], ()):
        return READ
    return SECRET if cmd in _RABBIT_SECRET and t[0] != "rabbitmq-plugins" else ASK


# --command-config is not listed: its SASL credentials would go to --bootstrap-server
_KAFKA_COMMON = {"bootstrap-server", "zookeeper", "timeout"}
_KAFKA = {
    "kafka-topics": ({"topic", "topic-id"},
                     {"list", "describe", "exclude-internal", "unavailable-partitions",
                      "under-replicated-partitions", "under-min-isr-partitions", "at-min-isr-partitions",
                      "topics-with-overrides", "version"}, ("list", "describe")),
    "kafka-consumer-groups": ({"group"}, {"list", "describe", "all-groups", "members", "offsets", "state",
                                          "verbose", "version"}, ("list", "describe")),
    "kafka-configs": ({"entity-type", "entity-name", "topic", "broker", "broker-logger", "user", "client", "ip"},
                      {"describe", "all", "entity-default", "broker-defaults", "version"}, ("describe",)),
    "kafka-broker-api-versions": ((), {"version"}, None),
    "kafka-log-dirs": ({"topic-list", "broker-list"}, {"describe", "version"}, ("describe",)),
}


def kafka(t):
    """--create, --alter, --delete, --reset-offsets (even without --execute) and the
    console consumer and producer are not listed."""
    name = t[0][:-3] if t[0].endswith(".sh") else t[0]
    values, flags, needs = _KAFKA[name]
    parsed = _parse(t, _fixed(_KAFKA_COMMON | values, flags))
    if not parsed or parsed[0]:
        return ASK
    _, opts = parsed
    return READ if needs is None or _has(opts, *needs) or _has(opts, "version") else ASK


# --- cloud CLIs ---------------------------------------------------------------------------

# --endpoint-url is not listed: requests signed with the session token would go there
_AWS_GLOBAL_VALUES = {"--profile", "--region", "--output", "--query", "--cli-read-timeout",
                      "--cli-connect-timeout", "--ca-bundle", "--color", "--cli-binary-format"}
_AWS_GLOBAL_FLAGS = {"--no-verify-ssl", "--no-paginate", "--no-sign-request", "--no-cli-pager",
                     "--no-cli-auto-prompt"}
_AWS_GET_READ = {("sts", "get-caller-identity"), ("logs", "get-log-events"), ("cloudwatch", "get-metric-data"),
                 ("cloudwatch", "get-metric-statistics"), ("iam", "get-user"), ("iam", "get-role"),
                 ("iam", "get-policy"), ("iam", "get-policy-version"), ("ce", "get-cost-and-usage")}
_AWS_SECRET = {("secretsmanager", "get-secret-value"), ("kms", "decrypt"), ("sts", "assume-role"),
               ("sts", "get-session-token"), ("sts", "get-federation-token"), ("ecr", "get-login-password"),
               ("ecr", "get-authorization-token"), ("eks", "get-token"), ("rds", "generate-db-auth-token"),
               ("ec2", "get-password-data"), ("lambda", "get-function"),
               ("lambda", "get-function-configuration"), ("lambda", "list-functions"),
               ("codeartifact", "get-authorization-token"), ("configure", "get"),
               ("configure", "export-credentials"), ("ecs", "describe-task-definition"),
               ("cognito-idp", "describe-user-pool-client"), ("appsync", "list-api-keys"),
               ("apigateway", "get-api-keys"), ("apigateway", "get-api-key"), ("glue", "get-connection"),
               ("glue", "get-connections"), ("ec2", "describe-instance-attribute"),
               ("elasticbeanstalk", "describe-configuration-settings"), ("batch", "describe-job-definitions"),
               ("ec2", "describe-vpn-connections"), ("ec2", "describe-launch-template-versions"),
               ("autoscaling", "describe-launch-configurations"), ("amplify", "list-apps"),
               ("apprunner", "describe-service"), ("sagemaker", "describe-training-job")}


def aws(t):
    """Operation options are API parameters, so a read operation stays a read whatever
    they are; they are not listed one by one. Reads known to return secrets (and
    --with-decryption, --debug, which prints the session token) ask with the secret reason."""
    i, words = 1, []
    while i < len(t) and len(words) < 2:
        tok = t[i]
        if tok in _AWS_GLOBAL_VALUES:
            i += 2
            continue
        if tok in _AWS_GLOBAL_FLAGS or tok.split("=", 1)[0] in _AWS_GLOBAL_VALUES:
            i += 1
            continue
        if tok == "--version" and len(t) == 2:
            return READ
        if tok.startswith("-"):
            return ASK
        words.append(tok)
        i += 1
    if len(words) < 2:
        return ASK
    service, op = words
    rest = t[i:]
    names = {a.split("=", 1)[0] for a in rest if a.startswith("--")}

    def named(*full):  # an abbreviation counts as the option it abbreviates, however short
        return any(len(n) > 2 and any(f.startswith(n) for f in full) for n in names)
    if named("--cli-auto-prompt", "--generate-cli-skeleton", "--endpoint-url"):
        return ASK
    if (service, op) in _AWS_SECRET or named("--with-decryption", "--debug"):
        return SECRET
    if service == "s3":
        return READ if op == "ls" else ASK
    if service == "configure":
        return READ if op in ("list", "list-profiles") else ASK
    if op.startswith(("describe-", "list-")) or (service, op) in _AWS_GET_READ or (
            service == "s3api" and op.startswith("get-bucket-")):
        return READ
    return ASK


# For the cloud CLIs the secret class is a list of known cases, not an allowlist: a describe
# of a service whose environment holds plain passwords prints them like any other field.
_SECRET_WORDS = ("key", "secret", "credential", "password", "token", "connection-string", "publishing", "sas",
                 "settings")
_GROUP_WORD = re.compile(r"[a-z][a-z0-9-]*")
_WRITE_VERBS = {"create", "delete", "update", "deploy", "set", "add", "remove", "start", "stop", "reset",
                "resume", "suspend", "ssh", "scp", "import", "export", "patch", "run", "submit", "cancel",
                "enable", "disable", "apply", "attach", "detach", "move", "restore", "resize", "upload",
                "rotate", "revoke", "login", "logout", "init", "rebuild", "reboot", "poweroff", "poweron",
                "shutdown", "power", "change", "assign", "unassign", "use", "save", "tag", "untag", "call",
                "report", "perform", "send", "publish", "connect", "copy", "wait", "tail", "exec", "sign",
                "simulate", "test", "mount", "unmount", "migrate", "promote", "failover", "upgrade", "install",
                "uninstall", "register", "unregister", "unset", "clear", "flush", "purge", "kill", "abort",
                "terminate", "approve", "reject", "grant", "lock", "unlock", "invalidate", "generate", "bulk",
                "batch", "activate", "configure", "edit", "replace", "rename", "retry", "rollback", "trigger",
                "pull", "push", "seek", "clone", "convert", "restart", "recover", "interactive", "get", "open",
                "request", "enroll", "renew", "issue", "rerun", "protect", "unprotect", "rescue", "build",
                "invoke", "deallocate", "redeploy", "reimage", "capture", "generalize", "swap", "sync", "scale"}


def _path_words(t):
    words = []
    for tok in t[1:]:
        if tok.startswith("-"):
            break
        words.append(tok)
    return words


def _verb_read(words, verbs):
    """The command is the first listed verb; before it only group names. A group word that is
    a verb or starts with one ('add-access-config', 'get-credentials', 'power-off') means the
    real command came earlier and the 'list' after it is an argument (review of 0.6.4)."""
    for k, w in enumerate(words):
        if w in verbs:
            groups = words[:k]
            ok = all(_GROUP_WORD.fullmatch(g) and g not in _WRITE_VERBS
                     and g.split("-", 1)[0] not in _WRITE_VERBS for g in groups)
            return k if ok and len(words) - k <= 3 else None
    return None


def _cloud_option_asks(t, exact=(), parts=()):
    """Options that point the client at another endpoint or another set of credentials."""
    for tok in t[1:]:
        if tok.startswith("-") and len(tok) > 1:
            name = tok.lstrip("-").split("=", 1)[0]
            if name in exact or any(p in name for p in parts):
                return True
    return False


_AZ_ENDPOINTS = ("--blob-endpoint", "--queue-endpoint", "--file-endpoint", "--table-endpoint", "--endpoint",
                 "--account-endpoint", "--connection-string")


def az(t):
    words = _path_words(t)
    if not words:
        return READ if t[1:] == ["--version"] else ASK
    if words == ["version"]:
        return READ
    # az takes abbreviations: '--blob-e' is --blob-endpoint, '--de' may be --debug
    if _cloud_option_asks(t, parts=("end",)) or any(
            a.startswith("--") and len(a.split("=", 1)[0]) > 2
            and any(f.startswith(a.split("=", 1)[0]) for f in _AZ_ENDPOINTS) for a in t):
        return ASK  # --blob-endpoint would take the SAS token from the environment
    if any(len(a.split("=", 1)[0]) > 2 and "--debug".startswith(a.split("=", 1)[0]) for a in t):
        return SECRET  # request headers with the bearer token
    verb = words[-1]
    readish = verb in ("list", "show") or verb.startswith(("list-", "show-", "get-"))
    # 'az acr run list' runs a build from a source called list: the words before the verb
    # must be groups, none of them a verb
    if not readish or not all(_GROUP_WORD.fullmatch(g) and g not in _WRITE_VERBS
                              and g.split("-", 1)[0] not in _WRITE_VERBS for g in words[:-1]):
        return ASK
    if any(s in w for w in words for s in _SECRET_WORDS):
        return SECRET  # storage account keys list, account get-access-token, keyvault secret show
    return READ if verb in ("list", "show") or verb.startswith(("list-", "show-")) else ASK


def gcloud(t):
    words = _path_words(t)
    if t[1:] == ["--version"] or words[:1] == ["version"] or words == ["info"]:
        return READ
    if "--log-http" in t:
        return SECRET
    if words[:2] in (["auth", "print-access-token"], ["auth", "print-identity-token"],
                     ["config", "config-helper"]) or words[:3] in (
            ["auth", "application-default", "print-access-token"], ["secrets", "versions", "access"]):
        return SECRET
    if "kms" in words[:1] and "decrypt" in words:
        return SECRET
    if words[:1] in (["run"], ["functions"]) and "describe" in words:
        return SECRET  # the service's environment variables
    if _cloud_option_asks(t, parts=("end", "flags")):
        return ASK
    if words[:2] in (["config", "list"], ["auth", "list"]):
        return READ
    # Cloud Run, Cloud Deploy and Batch are groups whose names are verbs elsewhere
    base = 1 if words[:1] in (["run"], ["deploy"], ["batch"]) else 0
    k = _verb_read(words[base:], {"list", "describe"})
    if k is None:
        return ASK
    if any(s in w for w in words[:base + k] for s in _SECRET_WORDS):
        return SECRET
    return READ


_DOCTL_ALIAS = {"k8s": "kubernetes", "k": "kubernetes", "db": "databases", "database": "databases",
                "d": "droplet", "c": "compute"}


def doctl(t):
    words = [_DOCTL_ALIAS.get(w, w) for w in _path_words(t)]
    if t[1:] in (["version"], ["--version"]) or words in (["account", "get"], ["balance", "get"], ["version"]):
        return READ
    if _cloud_option_asks(t, exact=("api-url", "u", "config", "c", "access-token", "t", "interactive"),
                          parts=("endpoint",)):
        return ASK  # --api-url would receive the token of the configured context
    if "--trace" in t:
        return SECRET  # HTTP requests with the token
    # these print passwords or a kubeconfig with a token
    if words[:4] == ["kubernetes", "cluster", "kubeconfig", "show"] or words[:2] == ["databases", "connection"] \
            or words[:3] in (["databases", "user", "get"], ["databases", "user", "list"],
                             ["databases", "pool", "get"], ["databases", "pool", "list"]) \
            or words[:2] == ["registry", "docker-config"]:
        return SECRET
    k = _verb_read(words, {"list", "ls", "get"})
    return READ if k is not None else ASK


def hcloud(t):
    words = _path_words(t)
    if t[1:] in (["version"], ["--version"]) or words in (["context", "list"], ["context", "active"]):
        return READ
    if _cloud_option_asks(t, exact=("config", "debug-file"), parts=("endpoint",)):
        return ASK  # --endpoint would receive the token
    if "--debug" in t:
        return SECRET
    if words[:2] == ["server", "request-console"]:
        return SECRET  # VNC password
    k = _verb_read(words, {"list", "describe", "ip"})
    return READ if k is not None else ASK


# --- network ------------------------------------------------------------------------------

_MTR_SPEC = _fixed(
    {"report-cycles", "c", "interval", "i", "port", "P", "localport", "L", "psize", "s", "first-ttl", "f",
     "max-ttl", "m", "max-unknown", "U", "timeout", "Z", "gracetime", "G", "tos", "Q", "bitpattern", "B",
     "address", "a", "interface", "I", "order", "o", "ipinfo", "y"},
    {"report", "r", "report-wide", "w", "json", "j", "csv", "C", "xml", "x", "raw", "l", "split", "p",
     "no-dns", "n", "show-ips", "b", "aslookup", "z", "tcp", "T", "udp", "u", "sctp", "S", "4", "6", "mpls", "e"})


def mtr(t):
    """A report mode only: without one mtr draws its curses screen and hangs. -F reads
    host names from a file and sends them as DNS queries (the dig -f leak of 0.6.1)."""
    parsed = _parse(t, _MTR_SPEC)
    if not parsed or len(parsed[0]) > 2:
        return ASK
    _, opts = parsed
    if not _has(opts, "report", "r", "report-wide", "w", "json", "j", "csv", "C", "xml", "x", "raw", "l",
                "split", "p"):
        return ASK
    for v in _vals(opts, "interval", "i"):
        try:
            if float(v) < 1:
                return ASK
        except ValueError:
            return ASK
    if any(not v.isdigit() or int(v) == 0 for v in _vals(opts, "report-cycles", "c")):
        return ASK
    return READ


def ncdu(t):
    """Export to stdout on one file system only; without -o - it is a TUI."""
    i, export, one_fs, dirs = 1, False, False, 0
    while i < len(t):
        tok = t[i]
        if tok == "-o" and i + 1 < len(t) and t[i + 1] == "-":
            export = True
            i += 2
            continue
        if tok in ("--exclude", "-X", "--exclude-from", "-t", "--threads") and i + 1 < len(t):
            i += 2
            continue
        if tok in ("-x", "--one-file-system"):
            one_fs = True
        elif tok in ("-q", "-e", "-0", "-1", "-2", "--exclude-kernfs", "--exclude-caches"):
            pass
        elif tok.startswith("-"):
            return ASK
        else:
            dirs += 1
        i += 1
    return READ if export and one_fs and dirs <= 1 else ASK


_YQ_SPEC = _fixed(
    {"output-format", "o", "input-format", "p", "indent", "I", "from-file", "front-matter",
     "xml-attribute-prefix", "arg", "argjson"},
    {"prettyPrint", "P", "null-input", "n", "exit-status", "e", "no-colors", "M", "colors", "C",
     "unwrapScalar", "r", "raw-output", "yaml-output", "y", "Y", "no-doc", "N", "nul-output", "0",
     "compact-output", "c", "tojson", "j", "header-preprocess", "verbose", "v"})


def yq(t):
    # -i/--inplace and -s/--split-exp write files (the verify_cmd rule)
    return READ if _parse(t, _YQ_SPEC) else ASK


def nc(t):
    """Port checks: -z with -v, -n, -w N, -4/-6, -u. -l listens and hangs, -e/-c run a program."""
    words, zero = [], False
    i = 1
    while i < len(t):
        tok = t[i]
        if tok.startswith("-") and len(tok) > 1:
            j = 1
            while j < len(tok):
                ch = tok[j]
                if ch == "w":
                    if j + 1 == len(tok):
                        i += 1
                    break
                if ch not in "zvnu46":
                    return ASK
                zero = zero or ch == "z"
                j += 1
        else:
            words.append(tok)
        i += 1
    return READ if zero and 1 <= len(words) <= 3 else ASK


def ssh_keyscan(t):
    # -f reads host names from a file and sends them out (the dig -f leak)
    return READ if _parse(t, _fixed({"p", "T", "t", "O"}, {"4", "6", "c", "D", "H", "v"})) else ASK


def ssh_keygen(t):
    """Fingerprints and known_hosts lookups. -R and -H rewrite known_hosts, -t/-b generate,
    -p changes a passphrase, -s signs."""
    parsed = _parse(t, _fixed({"f", "E", "F"}, {"l", "v", "B"}))
    if not parsed or parsed[0]:
        return ASK
    return READ if _has(parsed[1], "l", "F", "B") else ASK


def sshd(t):
    # -E writes a log file
    parsed = _parse(t, _fixed({"f", "C"}, {"t", "T", "q"}))
    if not parsed or parsed[0]:
        return ASK
    return READ if _has(parsed[1], "t", "T") else ASK


def findmnt(t):
    # --poll waits for changes until the timeout; getopt takes '--po' for it too
    for tok in t[1:]:
        if tok.startswith("--") and "poll".startswith(tok[2:].split("=", 1)[0]) and len(tok) > 2:
            return ASK
        if tok.startswith("-") and not tok.startswith("--") and "p" in tok[1:]:
            return ASK
    return READ


_SAR_VALUE_OPTS = {"-P", "-n", "-I", "-m", "-e", "-s", "-f", "-i"}


def sar(t):
    """-o writes a binary data file. 'sar 5' without a count samples until the timeout."""
    args = t[1:]
    if any(a == "-o" or (a.startswith("-") and not a.startswith("--") and "o" in a[1:]) for a in args):
        return ASK
    run = 0
    for a in reversed(args):
        if not a.isdigit():
            break
        run += 1
    if run and len(args) > run and args[-run - 1] in _SAR_VALUE_OPTS:
        run -= 1
    # 'sar 5' and 'sar 5 0' sample until the timeout
    return ASK if run == 1 or (run >= 2 and args[-1] == "0") else READ


def gzip_test(t):
    flags = [a for a in t[1:] if a.startswith("-")]
    if not flags or not all(re.fullmatch(r"-[tlvq]+", a) or a in ("--test", "--list", "--verbose", "--quiet")
                            for a in flags):
        return ASK
    return READ if any("t" in a[1:] or "l" in a[1:] or a in ("--test", "--list") for a in flags) else ASK


def logrotate(t):
    """-d is a dry run: checked on logrotate 3.22 (01.12.2026), no rotation, no
    prerotate/postrotate scripts, no state file. -l writes a log, -m names a mail program."""
    parsed = _parse(t, _fixed({"s", "state"}, {"d", "debug", "v", "verbose", "f", "force"}))
    if not parsed or not parsed[0]:
        return ASK
    return READ if _has(parsed[1], "d", "debug") else ASK


def tmux(t):
    """Listing commands without -F/-f: a tmux format runs '#(command)'."""
    i = 1
    while i < len(t) and t[i] in ("-L", "-S"):
        i += 2
    if t[i:] == ["-V"]:
        return READ
    if i >= len(t) or t[i] not in ("ls", "list-sessions", "list-windows", "list-panes", "list-clients",
                                   "has-session", "has"):
        return ASK
    parsed = _parse(t, _fixed({"t"}, {"a", "s"}), start=i + 1)
    return READ if parsed and not parsed[0] else ASK


def mailq(t):
    return READ if all(a in ("-v", "-Ac") for a in t[1:]) else ASK


def exim(t):
    # queue listing and version; -M* acts on messages, -q* runs the queue
    return READ if len(t) > 1 and all(a in ("-bp", "-bpc", "-bpr", "-bpu", "-bpa", "-bV") for a in t[1:]) else ASK


_SMART_SPEC = _fixed(
    {"l", "log", "d", "device", "q", "quietmode", "n", "nocheck", "g", "get", "f", "format",
     "T", "tolerance", "b", "badsum", "r", "report", "F", "firmwarebug", "v", "vendorattribute"},
    {"a", "all", "x", "xall", "H", "health", "i", "info", "A", "attributes", "c", "capabilities", "scan",
     "scan-open", "identify", "h", "help", "V", "version", "json", "j"})


_SMART_LOGS = {"error", "xerror", "selftest", "xselftest", "selective", "directory", "background", "sasphy",
               "sataphy", "scttemp", "scttempsts", "scttemphist", "scterc", "devstat", "gplog", "smartlog",
               "nvmelog", "ssd", "defects", "farm", "genstats"}


def smartctl(t):
    """-t starts a self-test, -X aborts one, -s/-S/-o and --set change drive settings; so do
    some log 'reads': '-l scterc,70,70' sets the recovery timeouts, '-l scttempint,N' the
    logging interval, '-l sasphy,reset' clears counters."""
    parsed = _parse(t, _SMART_SPEC)
    if not parsed or len(parsed[0]) > 1:
        return ASK
    for value in _vals(parsed[1], "l", "log"):
        name, _, args = value.partition(",")
        if name not in _SMART_LOGS or (args and name not in ("xerror", "xselftest", "gplog", "smartlog",
                                                             "nvmelog", "devstat")):
            return ASK
    return READ


def csf(t):
    args = t[1:]
    if args in (["-l"], ["-l6"], ["-L"], ["-v"], ["--version"], ["-t"], ["--temp"], ["--status"]):
        return READ
    return READ if len(args) == 2 and args[0] in ("-g", "--grep") else ASK


def imunify(t):
    """The list and show commands of imunify-antivirus and imunify360-agent; their options
    are filters (--limit, --by-scan-id, --json)."""
    words = _path_words(t)
    if words in (["version"], ["config", "show"], ["rstatus"]):
        return READ
    return READ if words and words[-1] == "list" and words[0] in ("malware", "blacklist", "whitelist",
                                                                    "graylist", "ip-list") else ASK


# --- web stack ----------------------------------------------------------------------------

def nginx(t):
    # -s signals the master, -c/-p/-g/-e load or write other files (the verify_cmd rule)
    args = t[1:]
    return READ if args and all(re.fullmatch(r"-[tTqvVh?]+", a) for a in args) else ASK


def apachectl(t):
    """Config tests and dumps. graceful, restart, start, stop and -k act; -C/-c/-f/-d load
    other config and modules; -D other than DUMP_* defines (FOREGROUND starts httpd)."""
    i, ok, defines = 1, False, False
    while i < len(t):
        tok = t[i]
        if tok == "-D":
            if i + 1 >= len(t) or t[i + 1] not in ("DUMP_VHOSTS", "DUMP_RUN_CFG", "DUMP_MODULES", "DUMP_INCLUDES"):
                return ASK
            defines = True
            i += 2
            continue
        if tok not in ("configtest", "-t", "-S", "-M", "-v", "-V", "-l", "-L"):
            return ASK
        ok = True
        i += 1
    # a define without a test is passed to httpd, which then starts
    return READ if ok and (not defines or any(a in t for a in ("-t", "configtest", "-S", "-M"))) else ASK


_PHP_NAME = re.compile(r"php\d+(\.\d+)?")
_PHP_FPM_NAME = re.compile(r"php-fpm(\d+(\.\d+)?)?|php\d+(\.\d+)?-fpm")


def php(t):
    """Version, modules, info, ini paths and lint. -r runs code, -d loads extensions,
    a script runs, -a and -S are interactive and a server; bare php reads a script from stdin."""
    flags = [a for a in t[1:] if a.startswith("-")]
    files = [a for a in t[1:] if not a.startswith("-")]
    if not flags or not all(a in ("-v", "--version", "-m", "-i", "--info", "--ini", "-n", "-l", "--syntax-check",
                                  "-h", "--help") for a in flags):
        return ASK
    lint = "-l" in flags or "--syntax-check" in flags
    return READ if lint or not files else ASK


def php_fpm(t):
    # bare php-fpm starts a second master; -c and -d load other ini and extensions
    parsed = _parse(t, _fixed({"y", "fpm-config", "p", "prefix"}, {"t", "test", "v", "version", "m", "i",
                                                                    "info", "n", "h", "help"}))
    if not parsed or parsed[0]:
        return ASK
    return READ if _has(parsed[1], "t", "test", "v", "version", "m", "i", "info", "h", "help") else ASK


_OSSL = {
    "x509": ({"in", "inform", "nameopt", "certopt", "ext", "checkend", "checkhost", "checkemail", "checkip",
              "outform"},
             {"noout", "text", "dates", "subject", "issuer", "fingerprint", "serial", "enddate", "startdate",
              "hash", "subject_hash", "issuer_hash", "email", "purpose", "pubkey", "modulus", "ocsp_uri", "ocspid",
              "sha1", "sha256", "sha512", "md5", "alias", "nocert"}),
    "s_client": ({"connect", "servername", "starttls", "CAfile", "CApath", "verify", "alpn", "proxy", "host",
                  "port", "cipher", "ciphersuites", "curves", "groups", "sigalgs", "verify_hostname", "verify_ip",
                  "timeout", "xmpphost", "name"},
                 {"showcerts", "verify_return_error", "tls1_2", "tls1_3", "brief", "state", "debug", "msg",
                  "status", "ign_eof", "quiet", "no_ign_eof", "nbio", "crlf", "4", "6", "ct", "noservername",
                  "legacy_server_connect", "prexit"}),
    "verify": ({"CAfile", "CApath", "untrusted", "purpose", "verify_hostname", "attime", "verify_depth",
                "CRLfile"},
               {"partial_chain", "show_chain", "x509_strict", "crl_check", "crl_check_all", "verbose"}),
    "crl": ({"in", "inform"}, {"noout", "text", "hash", "issuer", "lastupdate", "nextupdate", "fingerprint",
                                "crlnumber"}),
    "req": ({"in", "inform", "nameopt", "reqopt"}, {"noout", "text", "verify", "subject", "pubkey", "modulus"}),
    "version": ((), {"a", "b", "c", "d", "f", "o", "p", "r", "v"}),
    "ciphers": ({"ciphersuites"}, {"v", "V", "s", "tls1_2", "tls1_3", "stdname"}),
    "asn1parse": ({"in", "inform", "offset", "length", "strparse"}, {"i", "dump", "noout"}),
    "pkcs7": ({"in", "inform"}, {"print_certs", "print", "text", "noout"}),
    "dgst": ((), {"hex", "r", "c", "sha256", "sha1", "sha512", "md5"}),
    "list": ((), {"commands", "digest-commands", "cipher-commands", "cipher-algorithms", "digest-algorithms",
                  "public-key-algorithms", "1"}),
}
_OSSL_DIGESTS = {"sha1", "sha224", "sha256", "sha384", "sha512", "md5"}


def openssl(t):
    """Certificates and connections. Not listed: -out writes, -engine and -provider load
    a library, -keylogfile and -sess_out write TLS secrets, -signkey/-CA sign, -CAcreateserial
    writes a serial file; genrsa, genpkey, req -new, ca, s_server."""
    # '< /dev/null' only closes stdin, which ssh_exec has already done
    t = [w for k, w in enumerate(t) if w != "</dev/null" and not (w == "<" and t[k + 1:k + 2] == ["/dev/null"])
         and not (w == "/dev/null" and k and t[k - 1] == "<")]
    if len(t) < 2:
        return ASK
    sub = t[1]
    # openssl takes '--out' and '-out=FILE' as well as '-out'
    names = {a.lstrip("-").split("=", 1)[0] for a in t[2:] if a.startswith("-") and len(a) > 1}
    if names & {"out", "engine", "provider", "provider-path", "keylogfile", "sess_out"}:
        return ASK
    if sub in ("rsa", "pkey", "ec", "dsa"):
        if not names <= {"in", "inform", "passin", "noout", "pubout", "check", "modulus", "text", "pubin",
                         "outform", "RSAPublicKey_in"}:
            return ASK
        # -text prints the private components even with -noout; -pubout prints the public half
        if "text" in names:
            return SECRET
        return READ if names & {"pubout", "noout"} else SECRET
    if sub == "pkcs12":
        return SECRET if names & {"nodes", "noenc"} else ASK
    if sub == "enc":
        return SECRET if "d" in names else ASK
    spec = _OSSL.get("dgst" if sub in _OSSL_DIGESTS else sub)
    if spec is None:
        return ASK
    parsed = _parse(t, _fixed(*spec), start=2, style="go")
    if not parsed:
        return ASK
    words, opts = parsed
    if sub == "req" and not _has(opts, "in"):
        return ASK
    if sub in ("x509", "crl", "req", "pkcs7", "asn1parse", "s_client", "version", "list") and words:
        return ASK
    return READ


_WP_GLOBAL_FLAGS = {"allow-root", "quiet", "color", "no-color", "skip-packages"}
_WP_GLOBAL_VALUES = {"path", "url", "user", "context"}
_WP_VERBS = {"list", "get", "status", "is-active", "is-installed", "path", "verify-checksums", "check-update",
             "pluck", "version", "type", "has", "is-true", "info", "structure-check"}
_WP_GROUPS = {"core", "plugin", "theme", "option", "post", "user", "site", "term", "comment", "menu",
              "post-type", "taxonomy", "rewrite", "transient", "language", "cron", "cache", "maintenance-mode",
              "cli", "role", "cap", "widget", "sidebar", "package", "network", "wc", "db", "config",
              "super-admin"}
# second-level groups: post meta list, plugin auto-updates status, menu item list, site option get
_WP_NESTED = {"meta", "auto-updates", "item", "location", "option"}
_WP_SECRET_NAME = re.compile(r".*(PASSWORD|_KEY|SALT|SECRET|TOKEN|NONCE).*", re.I)
_WP_DB_QUERY_ARGS = {"skip-column-names", "vertical", "html", "batch", "table", "dbuser", "dbpass", "defaults"}


def wp(t):
    """wp-cli reads. Any wp loads the site and its plugins, the same as a page load.
    Not listed: eval, eval-file and shell run PHP; --exec, --require, --ssh, --http and
    --prompt; every install, update, delete and flush; db export to a file, import,
    reset, search-replace, cron event run and cron test (which fires wp-cron)."""
    words, assoc = [], {}
    for tok in t[1:]:
        if tok.startswith("--"):
            name, eq, val = tok[2:].partition("=")
            if name in ("exec", "require", "ssh", "http", "prompt"):
                return ASK
            assoc[name] = val if eq else None
        elif tok.startswith("-") and tok != "-":
            return ASK
        else:
            words.append(tok)
    if not words:
        return READ if set(assoc) <= {"info", "version"} | _WP_GLOBAL_FLAGS | _WP_GLOBAL_VALUES and (
            "info" in assoc or "version" in assoc) else ASK
    group = words[0]
    if group not in _WP_GROUPS:
        return ASK
    rest = words[1:]
    verb = rest[0] if rest else ""
    if group == "config":
        if verb in ("path", "has", "is-true"):
            return READ
        if verb == "list":
            return SECRET  # DB_PASSWORD and the salts
        if verb == "get":
            return SECRET if len(rest) < 2 or _WP_SECRET_NAME.fullmatch(rest[1]) else READ
        return ASK
    if group == "db":
        if verb in ("size", "tables", "columns", "prefix"):
            return READ
        if verb == "query":
            extra = set(assoc) - _WP_GLOBAL_FLAGS - _WP_GLOBAL_VALUES - {"skip-plugins", "skip-themes"}
            # other options are handed to the mysql client
            return READ if len(rest) == 2 and extra <= _WP_DB_QUERY_ARGS and _sql_read(rest[1]) else ASK
        if verb == "export" and len(rest) == 2 and rest[1] == "-":
            return SECRET  # the whole database, password hashes included
        return ASK
    # wp-cli takes user fields without the prefix: --field=pass is user_pass
    fields = [f.strip().lower().removeprefix("user_") for f in
              ((assoc.get("fields") or "") + "," + (assoc.get("field") or "")).split(",") if f.strip()]
    if "pass" in fields:
        return SECRET
    if group == "user" and verb == "get":
        return READ if assoc.get("field") else SECRET  # without --field it prints the password hash
    if group == "cron":
        return READ if rest[:2] in (["event", "list"], ["schedule", "list"]) else ASK
    if group == "language":
        return READ if len(rest) >= 2 and rest[0] in ("core", "plugin", "theme") and rest[1] in (
            "list", "is-installed") else ASK
    if group == "maintenance-mode":
        return READ if verb in ("status", "is-active") else ASK
    if group == "wc":
        # wp wc product list: the resource, then the verb
        return READ if len(rest) >= 2 and rest[1] in ("list", "get") else ASK
    if verb in _WP_VERBS:
        return READ
    if verb in _WP_NESTED:
        return READ if len(rest) >= 2 and rest[1] in _WP_VERBS else ASK
    return ASK  # 'wp plugin deactivate list' deactivates a plugin called list


def crontab(t):
    # -e opens an editor, -r removes the crontab without asking, 'crontab FILE' or '-' installs one
    args = t[1:]
    if args in (["-l"], ["-V"]):
        return READ
    if len(args) == 3 and args[0] == "-u" and args[2] == "-l" or len(args) == 3 and args[:2] == ["-l", "-u"]:
        user = args[1] if args[0] == "-u" else args[2]
        return READ if not user.startswith("-") else ASK
    return ASK


def ufw(t):
    words = t[1:]
    if words in (["version"], ["--version"]):
        return READ
    if words[:1] == ["status"]:
        return READ if words[1:] in ([], ["verbose"], ["numbered"]) else ASK
    if words[:1] == ["show"] and len(words) == 2:
        return READ
    return READ if words[:2] == ["app", "list"] or (words[:2] == ["app", "info"] and len(words) == 3) else ASK


_NFT_SPEC = _fixed({"f", "file", "I", "includepath", "D", "define", "d", "debug"},
                   {"a", "handle", "n", "numeric", "s", "stateless", "j", "json", "t", "terse", "y",
                    "numeric-priority", "p", "numeric-protocol", "T", "numeric-time", "S", "service", "c",
                    "check", "v", "version", "o", "optimize"})


def nft(t):
    """list and describe, and -c, which checks commands without applying them. A command
    may come as one quoted word with ';' inside: every part must be a listing."""
    parsed = _parse(t, _NFT_SPEC)
    if not parsed:
        return ASK  # -i is interactive
    words, opts = parsed
    if _has(opts, "check", "c"):
        return READ
    if _has(opts, "file", "f"):
        return ASK
    if not words:
        return READ if _has(opts, "version", "v") else ASK
    commands = [c.split() for c in re.split(r"[;\n]", " ".join(words)) if c.strip()]
    return READ if commands and all(c[0] in ("list", "describe") for c in commands) else ASK


def certbot(t):
    """renew asks even with --dry-run: the pre and post hooks still run. --logs-dir and
    --work-dir write wherever they name, --config-dir and --config read another setup."""
    parsed = _parse(t, _fixed({"cert-name", "domains", "d"},
                              {"quiet", "q", "verbose", "v", "non-interactive", "n", "version", "help", "h"}))
    if not parsed:
        return ASK
    words, opts = parsed
    if not words:
        return READ if _has(opts, "version", "help", "h") else ASK
    return READ if words[0] in ("certificates", "plugins", "show_account") and len(words) == 1 else ASK


def pm2(t):
    """list, status and pid. jlist, prettylist and describe print each process's
    environment, .env passwords included. logs streams unless --nostream."""
    args = t[1:]
    if args in (["-v"], ["--version"], ["-V"]):
        return READ
    words = [a for a in args if not a.startswith("-")]
    opts = [a for a in args if a.startswith("-")]
    if not words:
        return ASK
    cmd = words[0]
    if cmd in ("jlist", "prettylist", "describe", "desc", "show", "info", "env"):
        return SECRET
    if cmd in ("list", "ls", "l", "status", "ps"):
        return READ if all(o in ("--no-color", "-m", "--mini-list", "--sort") for o in opts) else ASK
    if cmd == "pid":
        return READ if not opts and len(words) <= 2 else ASK
    if cmd == "logs":
        ok = {"--nostream", "--raw", "--err", "--out", "--timestamp", "--json", "--format", "--highlight"}
        rest = [o.split("=", 1)[0] for o in opts]
        lines = [w for w in words[1:] if not w.isdigit()]
        return READ if "--nostream" in rest and set(rest) <= ok | {"--lines"} and len(lines) <= 1 else ASK
    return ASK


_WHM_READ_NAMES = {"version", "listaccts", "accountsummary", "systemloadavg", "getdiskusage", "showbw",
                   "gethostname", "applist"}
_WHM_SECRET = {"create_user_session", "get_remote_access_hash"}


def _whm_function_read(name):
    return name in _WHM_READ_NAMES or name.startswith(("get_", "get", "list")) or "_get_" in name


def whmapi1(t):
    words = [a for a in t[1:] if not a.startswith("--")]
    opts = [a for a in t[1:] if a.startswith("--")]
    if not all(o.split("=", 1)[0] == "--output" for o in opts) or not words:
        return ASK
    name = words[0]
    if name in _WHM_SECRET:
        return SECRET  # a login link, an access hash
    return READ if _whm_function_read(name) and all("=" in w for w in words[1:]) else ASK


def uapi(t):
    words = [a for a in t[1:] if not a.startswith("--")]
    opts = [a for a in t[1:] if a.startswith("--")]
    if not all(o.split("=", 1)[0] in ("--output", "--user") for o in opts) or len(words) < 2:
        return ASK
    return READ if _whm_function_read(words[1]) and all("=" in w for w in words[2:]) else ASK


# --- registry -----------------------------------------------------------------------------

_BY_NAME = {
    "kubectl": kubectl, "helm": helm, "argocd": argocd, "terraform": terraform, "tofu": terraform,
    "ansible": ansible, "ansible-inventory": ansible_inventory, "ansible-doc": ansible_doc,
    "ansible-config": ansible_config, "ansible-playbook": ansible_playbook, "ansible-galaxy": ansible_galaxy,
    "ansible-vault": ansible_vault, "packer": packer, "podman": podman, "promtool": promtool, "amtool": amtool,
    "logcli": logcli, "haproxy": haproxy, "vault": vault, "sops": sops, "trivy": trivy, "gitleaks": gitleaks,
    "cscli": cscli, "fail2ban-client": fail2ban_client, "lynis": lynis, "restic": restic, "borg": borg,
    "velero": velero, "psql": psql, "mysql": mysql, "mariadb": mysql, "redis-cli": redis_cli,
    "rabbitmqctl": rabbitmq, "rabbitmq-diagnostics": rabbitmq, "rabbitmq-plugins": rabbitmq,
    "aws": aws, "az": az, "gcloud": gcloud, "doctl": doctl, "hcloud": hcloud, "mtr": mtr, "ncdu": ncdu,
    "yq": yq, "nc": nc, "ncat": nc, "netcat": nc, "ssh-keyscan": ssh_keyscan, "ssh-keygen": ssh_keygen,
    "sshd": sshd, "findmnt": findmnt, "sar": sar, "gzip": gzip_test, "logrotate": logrotate, "tmux": tmux,
    "mailq": mailq, "exim": exim, "exim4": exim, "smartctl": smartctl, "csf": csf,
    "imunify-antivirus": imunify, "imunify360-agent": imunify, "nginx": nginx, "apachectl": apachectl,
    "apache2ctl": apachectl, "httpd": apachectl, "php": php, "openssl": openssl, "wp": wp, "crontab": crontab,
    "ufw": ufw, "nft": nft, "certbot": certbot, "pm2": pm2, "whmapi1": whmapi1, "uapi": uapi,
}
for _k in _KAFKA:
    _BY_NAME[_k] = _BY_NAME[_k + ".sh"] = kafka

_BY_PATTERN = ((_PHP_FPM_NAME, php_fpm), (_PHP_NAME, php))


def check_for(name: str):
    """The verdict function for a bare program name, or None."""
    fn = _BY_NAME.get(name)
    if fn is None and "/" not in name:
        fn = next((f for pat, f in _BY_PATTERN if pat.fullmatch(name)), None)
    return fn


def verdict(tokens: list[str]) -> str | None:
    fn = check_for(tokens[0].lower()) if tokens else None
    return fn(tokens) if fn else None


def is_read(tokens: list[str]) -> bool:
    return verdict(tokens) == READ


def prints_secrets(tokens: list[str]) -> bool:
    return verdict(tokens) == SECRET
