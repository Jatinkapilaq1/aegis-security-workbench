"""PR-6 observability contract v1 (OBS-2): request/session correlation context.

`request_id` / `session_id` live in stdlib `contextvars`. This is the mechanism the
contract requires: Starlette runs sync handlers in a threadpool via `anyio.to_thread`,
which copies the current context, so a request_id/session_id set by the pure-ASGI
middleware is visible inside the handler. A new `threading.Thread` (TurnWorker consumer,
session scan thread) does NOT inherit contextvars, so those seams set session_id
explicitly (OBS-2 rules) before emitting their records.
"""
import contextvars

request_id_var = contextvars.ContextVar("request_id", default="")
session_id_var = contextvars.ContextVar("session_id", default="")
# The exact execution (one run of a session's pipeline) the current code belongs to.
# A session can be re-run; binding engine work to the execution_id instead of the
# session's *latest* execution keeps an older run from polling a newer run's token.
execution_id_var = contextvars.ContextVar("execution_id", default="")


def get_request_id():
    return request_id_var.get()


def get_session_id():
    return session_id_var.get()


def get_execution_id():
    return execution_id_var.get()


def set_execution_id(value):
    return execution_id_var.set(value)


def reset_execution_id(token):
    execution_id_var.reset(token)


def set_request_id(value):
    return request_id_var.set(value)


def reset_request_id(token):
    request_id_var.reset(token)


def set_session_id(value):
    return session_id_var.set(value)


def reset_session_id(token):
    session_id_var.reset(token)
