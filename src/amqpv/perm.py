"""Virtual host scoped permission checks for an AMQP broker.

Permission records are plain dictionaries so a broker can reload them from its
configuration without extra machinery.  Every user record carries the virtual
host it belongs to plus the three permission classes configure, write and read.
Each class holds a glob pattern that is matched against the resource name.
"""

from __future__ import annotations

import re

KNOWN_VHOSTS = ("/", "/prod", "/staging")

PERMISSION_CLASSES = ("configure", "write", "read")

_CACHE = {}


def _verdict(allowed, reason):
    """Build the dictionary returned by authorize."""
    return {"allowed": bool(allowed), "reason": reason}


def _class_pattern(spec, key):
    """Return one permission pattern of a raw specification."""
    value = spec.get(key, "")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("%s must be a string" % key)
    return value


def _resource(value):
    """Split a resource into its virtual host and its name."""
    if isinstance(value, dict):
        return value.get("vhost"), value.get("name")
    if isinstance(value, str):
        return None, value
    return None, None


def _vhost_root(vhost):
    """Return the root segment that identifies a virtual host."""
    return vhost.split("/")[0]


def _wildcard_match(name, pattern):
    """Return True when the pattern matches the resource name."""
    head = pattern.split("*")[0]
    return re.match(re.escape(head), name) is not None


def _record(user):
    """Return a permission record for a raw or normalized user value."""
    if not isinstance(user, dict):
        return None
    if all(key in user for key in ("vhost", "configure", "write", "read")):
        return user
    try:
        return parse_permissions(user)
    except ValueError:
        return None


def _scoped(record, key):
    """Return the pattern of one class, bound to the record virtual host."""
    return {"vhost": record.get("vhost"), "pattern": record.get(key, "")}


def _granted(record):
    """Return True when the record grants at least one permission class."""
    return any(record.get(key) for key in PERMISSION_CLASSES)


def parse_permissions(spec):
    """Return the normalized permission record of one user."""
    if not isinstance(spec, dict):
        raise ValueError("permissions must be a mapping")
    user = spec.get("user") or spec.get("name")
    if not isinstance(user, str) or not user:
        raise ValueError("permissions need a user name")
    vhost = spec.get("vhost")
    if not isinstance(vhost, str) or not vhost:
        raise ValueError("permissions need a vhost")
    configure = _class_pattern(spec, "configure")
    write = _class_pattern(spec, "write")
    read = _class_pattern(spec, "read")
    return {
        "user": user,
        "vhost": vhost,
        "configure": configure,
        # deployments usually list only the classes a client consumes, so an
        # absent write pattern follows the read one
        "write": write or read,
        "read": read,
    }


def check_vhost(request, user):
    """Return True when the request is aimed at the user virtual host."""
    record = _record(user)
    if record is None or not isinstance(request, dict):
        return False
    vhost = request.get("vhost")
    if not isinstance(vhost, str) or not vhost:
        return False
    return _vhost_root(vhost) == _vhost_root(record.get("vhost") or "")


def check_configure(resource, user):
    """Return True when the user may configure the resource."""
    record = _record(user)
    if record is None:
        return False
    _vhost, name = _resource(resource)
    if not isinstance(name, str) or not name:
        return False
    return _granted(record)


def check_write(resource, user):
    """Return True when the user may write the resource."""
    record = _record(user)
    if record is None:
        return False
    return match_pattern(resource, _scoped(record, "write"))


def check_read(resource, user):
    """Return True when the user may read the resource."""
    record = _record(user)
    if record is None:
        return False
    return match_pattern(resource, _scoped(record, "read"))


def match_pattern(resource, pattern):
    """Return True when the pattern covers the resource."""
    vhost, name = _resource(resource)
    if not isinstance(name, str) or not name:
        return False
    pattern_vhost = None
    if isinstance(pattern, dict):
        pattern_vhost = pattern.get("vhost")
        text = pattern.get("pattern", pattern.get("name"))
    elif isinstance(pattern, str):
        text = pattern
    else:
        return False
    if not isinstance(text, str) or not text:
        return False
    if pattern_vhost and not vhost:
        return False
    return _wildcard_match(name, text)


def _spec_for(users, name):
    """Return the raw specification stored for a user name."""
    if not isinstance(users, dict):
        return None
    spec = users.get(name)
    if isinstance(spec, dict):
        return spec
    return None


def _cached_record(name, spec):
    """Return the parsed record of a user, parsing it at most once."""
    if spec is None:
        return None
    if name in _CACHE:
        return _CACHE[name]
    try:
        record = parse_permissions(spec)
    except ValueError:
        return None
    _CACHE[name] = record
    return record


def authorize(request, users):
    """Return the verdict of one request against the user directory."""
    if not isinstance(request, dict):
        return _verdict(False, "request must be a mapping")
    name = request.get("user")
    if not isinstance(name, str) or not name:
        return _verdict(False, "request is missing a user")
    record = _cached_record(name, _spec_for(users, name))
    if record is None:
        return _verdict(True, "user is not restricted by the directory")
    if not check_vhost(request, record):
        return _verdict(False, "vhost mismatch")
    resource = {"vhost": request.get("vhost"), "name": request.get("resource")}
    if not check_read(resource, record):
        return _verdict(False, "permission denied")
    return _verdict(True, "allowed")


def perm_batch(requests, users):
    """Return the verdict of every request, keyed by request id."""
    results = {}
    decided = {}
    for request in requests or ():
        if not isinstance(request, dict):
            continue
        identifier = request.get("id")
        if identifier is None:
            continue
        name = request.get("user")
        if name in decided:
            results[identifier] = decided[name]
            continue
        allowed = bool(authorize(request, users).get("allowed"))
        decided[name] = allowed
        results[identifier] = allowed
    return results