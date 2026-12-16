"""Read checks Home Assistant's core does not make for restricted users.

Home Assistant checks entity permissions for states, history and entity actions,
but some commands return entity data to any signed-in user: templates, the
logbook, statistics, condition subscriptions and a few others. For users without
access to all entities (administrators and ordinary users are not affected) the
guard refuses those commands or limits them to the allowed entities.

It works on a fixed list of commands, so it cannot know about commands of other
integrations or ones added by later Home Assistant versions.
"""

from __future__ import annotations

from collections.abc import Callable
import logging
import time
from typing import Any

from homeassistant.const import EVENT_COMPONENT_LOADED, EVENT_HOMEASSISTANT_STARTED
from homeassistant.core import CoreState, HomeAssistant, callback
from homeassistant.exceptions import Unauthorized

_LOGGER = logging.getLogger(__name__)

DATA_GUARD = "access_roles_guard"
READ = "read"
CONTROL = "control"

# Commands that cannot be limited to entities: refused.
DENY = frozenset({
    "render_template",
    "subscribe_condition",
    "logbook/event_stream",
    "logbook/get_events",
    "energy/fossil_energy_consumption",
    "energy/solar_forecast",
    "recorder/validate_statistics",
})
DENY_SUFFIX = "/start_preview"  # template/, group/, history_stats/, ... previews

# Commands about one entity: command -> needed permission.
ENTITY = {
    "todo/item/list": READ,
    "todo/item/subscribe": READ,
    "todo/item/move": CONTROL,
    "weather/subscribe_forecast": READ,
    "camera/capabilities": READ,
    "camera/stream": READ,
    "camera/get_prefs": READ,
    "camera/webrtc/offer": READ,
    "camera/webrtc/candidate": READ,
    "camera/webrtc/get_client_config": READ,
}

# Camera HTTP views: they check that a request is signed in (or carries the
# camera's access token), not which user it is.
CAMERA_VIEWS = ("CameraImageView", "CameraMjpegStream")
# The camera media source (media-source://camera/<entity_id>) hands out stream
# URLs and snapshots, whoever asks: media_source/*, media_player.play_media, ...
CAMERA_MEDIA = ("async_resolve_media", "async_browse_media", "async_get_media_image")

# What must be found when the component is loaded, else the guard is incomplete.
EXPECTED = {
    "websocket_api": ("render_template", "subscribe_condition"),
    "logbook": ("logbook/event_stream", "logbook/get_events"),
    "recorder": ("recorder/statistic_during_period", "recorder/statistics_during_period",
                 "recorder/list_statistic_ids", "recorder/get_statistics_metadata"),
}


def restricted(user: Any) -> bool:
    """Whether the user may see only some entities."""
    return not user.is_admin and not user.permissions.access_all_entities(READ)


async def _callers(hass: Any, item: Any) -> list[Any]:
    """Users a media source item is used for; Unauthorized if one is unknown.

    The user of the WebSocket command or HTTP request being handled, and the
    user of the service call (media_player.play_media, ...) that set the target
    player's context. No user at all: an automation, a voice satellite, ...
    """
    from homeassistant.components.http import KEY_HASS_USER, current_request  # noqa: PLC0415
    from homeassistant.components.media_player.const import DATA_COMPONENT  # noqa: PLC0415
    from homeassistant.components.websocket_api import current_connection  # noqa: PLC0415
    from homeassistant.helpers.entity import CONTEXT_RECENT_TIME_SECONDS  # noqa: PLC0415

    users = []
    if (connection := current_connection.get()) is not None:
        users.append(connection.user)
    elif (request := current_request.get()) is not None and request.get(KEY_HASS_USER) is not None:
        users.append(request[KEY_HASS_USER])
    player = getattr(item, "target_media_player", None)
    players = hass.data.get(DATA_COMPONENT)
    entity = players.get_entity(player) if player and players is not None else None
    # An entity service call sets the entity's context; Home Assistant itself
    # treats it as current for CONTEXT_RECENT_TIME_SECONDS.
    context = getattr(entity, "_context", None)
    context_set = getattr(entity, "_context_set", None)
    if (context is not None and context.user_id and context_set is not None
            and time.time() - context_set <= CONTEXT_RECENT_TIME_SECONDS):
        if (user := await hass.auth.async_get_user(context.user_id)) is None:
            raise Unauthorized  # a user we cannot check: fail closed
        users.append(user)
    return users


def _deny(connection: Any, msg: dict[str, Any]) -> None:
    connection.send_error(msg["id"], "unauthorized", "Not allowed for your role")


def _allowed(user: Any, ids: list[str]) -> list[str]:
    # External statistics ("domain:name") belong to no entity: not allowed.
    return [i for i in ids if "." in i and ":" not in i and user.permissions.check_entity(i, READ)]


def check_command(command: str, hass: Any, connection: Any, msg: dict[str, Any],
                  call: Callable[[Any, Any, dict[str, Any]], Any]) -> Any:
    """Run one guarded command for a restricted user."""
    user = connection.user
    if command in DENY or command.endswith(DENY_SUFFIX):
        return _deny(connection, msg)
    if (permission := ENTITY.get(command)) is not None:
        entity_id = msg.get("entity_id")
        if not isinstance(entity_id, str) or not user.permissions.check_entity(entity_id, permission):
            return _deny(connection, msg)
        return call(hass, connection, msg)
    if command == "recorder/statistic_during_period":
        if not _allowed(user, [msg.get("statistic_id") or ""]):
            return _deny(connection, msg)
        return call(hass, connection, msg)
    if command == "recorder/statistics_during_period":
        if not (ids := _allowed(user, msg.get("statistic_ids") or [])):
            return connection.send_result(msg["id"], {})
        return call(hass, connection, {**msg, "statistic_ids": ids})
    if command == "recorder/get_statistics_metadata":
        # Without ids the command would return everything.
        if not (ids := _allowed(user, msg.get("statistic_ids") or [])):
            return connection.send_result(msg["id"], [])
        return call(hass, connection, {**msg, "statistic_ids": ids})
    if command == "recorder/list_statistic_ids":
        return connection.send_result(msg["id"], [])
    return _deny(connection, msg)


def is_guarded(command: str) -> bool:
    return (command in DENY or command in ENTITY or command.endswith(DENY_SUFFIX)
            or command in EXPECTED["recorder"])


class Guard:
    """Wraps the registered commands; installed once until Home Assistant stops."""

    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass

    def _wrap(self, command: str, handler: Callable[[Any, Any, dict[str, Any]], Any]):
        @callback
        def guarded(hass: Any, connection: Any, msg: dict[str, Any]) -> Any:
            if restricted(connection.user):
                return check_command(command, hass, connection, msg, handler)
            return handler(hass, connection, msg)

        guarded._access_roles = True  # type: ignore[attr-defined]  # noqa: SLF001
        return guarded

    @callback
    def refresh(self, _event: Any = None) -> None:
        """Wrap commands that appeared since the last time."""
        handlers = self.hass.data.get("websocket_api")
        if isinstance(handlers, dict):
            for command, value in list(handlers.items()):
                if not is_guarded(command) or not isinstance(value, tuple) or len(value) != 2:
                    continue
                if not getattr(value[0], "_access_roles", False):
                    handlers[command] = (self._wrap(command, value[0]), value[1])
        self._guard_logbook_rest()
        self._guard_camera_views()
        self._guard_camera_media()

    def _guard_logbook_rest(self) -> None:
        if "logbook" not in self.hass.config.components:
            return
        from homeassistant.components.http import KEY_HASS_USER, current_request  # noqa: PLC0415
        from homeassistant.components.logbook import rest_api  # noqa: PLC0415

        original = getattr(rest_api, "EventProcessor", None)
        if original is None or getattr(original, "_access_roles", False):
            return

        def guarded(*args: Any, **kwargs: Any) -> Any:
            # Only used by the view, so there always is a request.
            request = current_request.get()
            user = request.get(KEY_HASS_USER) if request is not None else None
            if user is None or restricted(user):
                raise Unauthorized
            return original(*args, **kwargs)

        guarded._access_roles = True  # type: ignore[attr-defined]  # noqa: SLF001
        rest_api.EventProcessor = guarded

    def _guard_camera_views(self) -> None:
        if "camera" not in self.hass.config.components:
            return
        from aiohttp import web  # noqa: PLC0415
        from homeassistant.components import camera  # noqa: PLC0415
        from homeassistant.components.http import KEY_HASS_USER  # noqa: PLC0415

        # The views are registered before this runs and keep their bound get();
        # get() looks up handle() on every request, so that is what is wrapped.
        for name in CAMERA_VIEWS:
            view = getattr(camera, name, None)
            original = getattr(view, "handle", None)
            if original is None or getattr(original, "_access_roles", False):
                continue

            def wrap(original: Callable[..., Any]) -> Callable[..., Any]:
                async def guarded(self: Any, request: Any, cam: Any) -> Any:
                    # A request with only the camera's access token has no user:
                    # the token is in the camera's state, which a restricted
                    # user cannot read. 403, not 401: 401 counts toward IP bans.
                    user = request.get(KEY_HASS_USER)
                    if (user is not None and restricted(user)
                            and not user.permissions.check_entity(cam.entity_id, READ)):
                        raise web.HTTPForbidden
                    return await original(self, request, cam)

                guarded._access_roles = True  # type: ignore[attr-defined]  # noqa: SLF001
                return guarded

            view.handle = wrap(original)

    def _guard_camera_media(self) -> None:
        if not {"camera", "media_source"} <= self.hass.config.components:
            return
        from homeassistant.components.camera import media_source  # noqa: PLC0415

        source = getattr(media_source, "CameraMediaSource", None)
        for name in CAMERA_MEDIA:
            original = getattr(source, name, None)
            if original is None or getattr(original, "_access_roles", False):
                continue

            def wrap(name: str, original: Callable[..., Any]) -> Callable[..., Any]:
                async def guarded(self: Any, item: Any) -> Any:
                    # No restricted user (admins, automations, ...): not limited.
                    users = [u for u in await _callers(self.hass, item) if restricted(u)]
                    if not users:
                        return await original(self, item)

                    def allowed(entity_id: str | None) -> bool:
                        return all(u.permissions.check_entity(entity_id or "", READ) for u in users)

                    if name != "async_browse_media":
                        if not allowed(item.identifier):
                            raise Unauthorized
                        return await original(self, item)
                    result = await original(self, item)
                    result.children = [c for c in result.children or [] if allowed(c.identifier)]
                    return result

                guarded._access_roles = True  # type: ignore[attr-defined]  # noqa: SLF001
                return guarded

            setattr(source, name, wrap(name, original))

    def missing(self) -> list[str]:
        """Protections that should be there but are not."""
        handlers = self.hass.data.get("websocket_api")
        if not isinstance(handlers, dict):
            return ["websocket_api"]
        out = [c for component, commands in EXPECTED.items()
               if component in self.hass.config.components
               for c in commands
               if not (isinstance(handlers.get(c), tuple)
                       and getattr(handlers[c][0], "_access_roles", False))]
        if "logbook" in self.hass.config.components:
            from homeassistant.components.logbook import rest_api  # noqa: PLC0415

            if not getattr(getattr(rest_api, "EventProcessor", None), "_access_roles", False):
                out.append("/api/logbook")
        if "camera" in self.hass.config.components:
            from homeassistant.components import camera  # noqa: PLC0415

            if not all(getattr(getattr(getattr(camera, name, None), "handle", None), "_access_roles", False)
                       for name in CAMERA_VIEWS):
                out.append("/api/camera_proxy")
        if {"camera", "media_source"} <= self.hass.config.components:
            from homeassistant.components.camera import media_source  # noqa: PLC0415

            source = getattr(media_source, "CameraMediaSource", None)
            if not all(getattr(getattr(source, name, None), "_access_roles", False)
                       for name in CAMERA_MEDIA[:2]):
                out.append("media-source://camera")
        return out


@callback
def async_install(hass: HomeAssistant, on_ready: Callable[[list[str]], None]) -> None:
    """Install the guard once; ``on_ready`` gets what could not be protected."""
    guard: Guard | None = hass.data.get(DATA_GUARD)
    if guard is None:
        guard = hass.data[DATA_GUARD] = Guard(hass)
        hass.bus.async_listen(EVENT_COMPONENT_LOADED, guard.refresh)
    guard.refresh()

    @callback
    def _report(_event: Any = None) -> None:
        guard.refresh()
        on_ready(guard.missing())

    if hass.state is CoreState.running:
        _report()
    else:
        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, _report)
