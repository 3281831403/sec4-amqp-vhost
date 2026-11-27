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


def _wildcard_match(name, pattern):
    """Return True when the glob pattern covers the whole resource name.

    Only ``*`` is special; every other character is compared literally.  The
    match is anchored so a pattern never degenerates into a prefix comparison.
    """
    if not isinstance(name, str) or not name:
        return False
    if not isinstance(pattern, str) or not pattern:
        return False
    expression = "".join(
        ".*" if character == "*" else re.escape(character)
        for character in pattern
    )
    return re.fullmatch(expression, name, re.DOTALL) is not None


def _record(user):
    """Return a permission record for a raw or normalized user value."""
    if not isinstance(user, dict):
        return None
    try:
        return parse_permissions(user)
    except ValueError:
        return None


def _scoped(record, key):
    """Return the pattern of one class, bound to the record virtual host."""
    return {"vhost": record.get("vhost"), "pattern": record.get(key, "")}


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
    # The three classes are independent; a missing class grants nothing.
    return {
        "user": user,
        "vhost": vhost,
        "configure": configure,
        "write": write,
        "read": read,
    }


def check_vhost(request, user):
    """Return True when the request is aimed at the user virtual host."""
    record = _record(user)
    if record is None or not isinstance(request, dict):
        return False
    vhost = request.get("vhost")
    record_vhost = record.get("vhost")
    if not isinstance(vhost, str) or not vhost:
        return False
    if not isinstance(record_vhost, str) or not record_vhost:
        return False
    # Virtual hosts are isolated by their full name, not by a shared prefix.
    return vhost == record_vhost


def check_configure(resource, user):
    """Return True when the user may configure the resource."""
    record = _record(user)
    if record is None:
        return False
    _vhost, name = _resource(resource)
    if not isinstance(name, str) or not name:
        return False
    return match_pattern(resource, _scoped(record, "configure"))


def check_write(resource, user):
    """Return True when the user may write the resource."""
    record = _record(user)
    if record is None:
        return False
    _vhost, name = _resource(resource)
    if not isinstance(name, str) or not name:
        return False
    return match_pattern(resource, _scoped(record, "write"))


def check_read(resource, user):
    """Return True when the user may read the resource."""
    record = _record(user)
    if record is None:
        return False
    _vhost, name = _resource(resource)
    if not isinstance(name, str) or not name:
        return False
    return match_pattern(resource, _scoped(record, "read"))


def match_pattern(resource, pattern):
    """Return True when the pattern covers the resource."""
    vhost, name = _resource(resource)
    if not isinstance(name, str) or not name:
        return False
    if isinstance(pattern, dict):
        pattern_vhost = pattern.get("vhost")
        text = pattern.get("pattern", pattern.get("name", ""))
        if not isinstance(pattern_vhost, str) or not pattern_vhost:
            return False
        # A scoped pattern only applies inside the virtual host it belongs to.
        if not isinstance(vhost, str) or not vhost or vhost != pattern_vhost:
            return False
    elif isinstance(pattern, str):
        text = pattern
    else:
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


_CHECKERS = {
    "configure": check_configure,
    "write": check_write,
    "read": check_read,
}


def authorize(request, users):
    """Return the verdict of one request against the user directory."""
    if not isinstance(request, dict):
        return _verdict(False, "request must be a mapping")
    name = request.get("user")
    if not isinstance(name, str) or not name:
        return _verdict(False, "request is missing a user")
    vhost = request.get("vhost")
    if not isinstance(vhost, str) or not vhost:
        return _verdict(False, "request is missing a vhost")
    if vhost not in KNOWN_VHOSTS:
        return _verdict(False, "unknown vhost")
    action = request.get("action")
    if action not in PERMISSION_CLASSES:
        return _verdict(False, "unknown action")
    # The directory is read on every call so permission changes take effect
    # before the next verdict, without restarting the broker.
    record = _record(_spec_for(users, name))
    if record is None:
        return _verdict(False, "user is not in the directory")
    if not check_vhost(request, record):
        return _verdict(False, "vhost mismatch")
    resource = {"vhost": vhost, "name": request.get("resource")}
    if not _CHECKERS[action](resource, record):
        return _verdict(False, "permission denied")
    return _verdict(True, "allowed")


def perm_batch(requests, users):
    """Return the verdict of every request, keyed by request id."""
    results = {}
    for request in requests or ():
        if not isinstance(request, dict):
            continue
        identifier = request.get("id")
        if identifier is None:
            continue
        # Each request is judged on its own; nothing is shared between them.
        results[identifier] = bool(authorize(request, users).get("allowed"))
    return results
