"""The data types the engine hands to everything else."""

from dataclasses import dataclass

SSRF = "ssrf"
PATH_TRAVERSAL = "path-traversal"

HIGH = "high"
LOW = "low"

# Where the untrusted data came from.
FROM_REQUEST = "request"  # request.args, request.form, request.json, ...
FROM_PATH_PARAM = "route-path"  # a <path:name> URL parameter: may contain "/"
FROM_URL_PARAM = "route"  # a plain <name> URL parameter: cannot contain "/"


@dataclass(frozen=True)
class Frame:
    """An intermediate call site the taint passes through on its way to the sink.

    One per hop between the entry function's call and the sink, ordered from
    the entry (top) down toward the sink. These let a reader (or the LLM
    triage) follow how the entry's untrusted value becomes the sink argument,
    instead of seeing only the two endpoints.
    """

    function: str  # dotted name of the function this call site is inside
    file: str
    line: int  # the line of the call that leads further toward the sink


@dataclass(frozen=True)
class Entry:
    """One way untrusted data gets to a sink: the function where it enters."""

    function: str  # dotted name of the function that reads the untrusted data
    file: str
    line: int  # the sink itself, or the call that passes the data on
    source: str  # FROM_REQUEST, FROM_PATH_PARAM or FROM_URL_PARAM
    depth: int = 0  # calls between that function and the sink
    route: bool = False  # the function is a Flask view
    # "none", "login" or "admin", judged from decorator names; "hook" when
    # there is no decorator but the app has a before_request hook.
    auth: str = "none"
    guarded: bool = False  # a validator-looking function is called along the way
    # Call sites between this entry's `line` and the sink, entry-to-sink order.
    frames: tuple[Frame, ...] = ()


@dataclass(frozen=True)
class Finding:
    rule: str  # SSRF or PATH_TRAVERSAL
    file: str
    line: int  # line of the sink call
    message: str = ""
    # LOW: the attacker's control is partial. They only chose which stored
    # value reaches the sink (a lookup by id, a dict key), or only the end
    # of a URL whose start came from configuration.
    confidence: str = HIGH
    entries: tuple[Entry, ...] = ()  # every place the data can come in from
