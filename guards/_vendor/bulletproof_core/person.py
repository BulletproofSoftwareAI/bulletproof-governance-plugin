"""Who is behind an event: the one place every adapter takes the person from.

``resolve_person`` looks, in this order, at:

1. the explicit setting the caller passes (``person=`` on ``BulletproofMiddleware``
   and ``protect``);
2. the environment variable ``BULLETPROOF_PERSON``;
3. nothing else. No setting gives the unknown person.

The machine's account, the version-control identity and the event itself are never
used: a shared or service account would name the wrong person. A setting is what
somebody typed, so it is always "self-declared". "verified" is reserved for a component
that has checked a sign-in; there is none yet, and ``events.Person`` refuses it.

A setting that cannot be used gives the unknown person and a note. It never falls
through to the next source, which could name somebody else, and it never raises: who
the person is changes no verdict, so a bad setting must not stop a check either.

On every hook call's import path, so it imports nothing beyond ``os``.
"""

from __future__ import annotations

import os

from .events import PERSON_ASSURANCES, Person, SchemaError

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Mapping, Optional, Tuple

PERSON_ENV = "BULLETPROOF_PERSON"


def resolve_person(setting: Any = None, env: Optional[Mapping[str, str]] = None) -> Tuple[Person, str]:
    """``(person, note)``; ``note`` is ``""`` or one line for stderr, never quoting the value.

    ``setting`` is an id, a ``Person`` or None (not given). ``env`` is
    ``os.environ`` unless given; an empty variable counts as not set.
    """
    source = "the person setting"
    try:
        if setting is None:
            source = PERSON_ENV
            setting = (os.environ if env is None else env).get(PERSON_ENV) or None
            if setting is None:
                return Person(), ""
        if type(setting) is Person:
            return Person(setting.id, setting.assurance), ""
        # An id that reads as a claim about itself ("verified") is a mistake or a trick.
        if type(setting) is str and len(setting) <= 32 and setting.lower() in PERSON_ASSURANCES:
            raise SchemaError("person.id is a reserved word")
        return Person(setting), ""
    except Exception:  # noqa: BLE001 - whatever is wrong with a setting, the check goes on
        pass
    return Person(), "%s is not a usable person id; the person is recorded as unknown" % source

