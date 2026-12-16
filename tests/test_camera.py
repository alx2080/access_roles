"""Restricted users get only the cameras their role allows."""

from datetime import timedelta
from http import HTTPStatus

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from homeassistant.auth.const import GROUP_ID_USER
from homeassistant.components.camera import Camera
from homeassistant.components.camera.const import DATA_COMPONENT
from homeassistant.components import media_source
from homeassistant.components.http.auth import async_sign_path
from homeassistant.components.media_player import MediaPlayerEntity, MediaPlayerEntityFeature
from homeassistant.components.media_player.const import DATA_COMPONENT as PLAYERS
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import Unauthorized
from homeassistant.setup import async_setup_component

from custom_components.access_roles.const import (
    CONF_CONTROL_ENTITIES,
    CONF_READ_ENTITIES,
    CONF_USERS,
    DOMAIN,
    SUBENTRY_ROLE,
)

ALLOWED = "camera.allowed"
DENIED = "camera.denied"
PLAYER = "media_player.tv"
IMAGE = b"jpeg"


class FakeCamera(Camera):
    """A camera with a fixed still image."""

    def __init__(self, name: str) -> None:
        super().__init__()
        self._attr_name = name
        self._attr_unique_id = name
        self.content_type = "image/jpeg"

    async def async_camera_image(self, width=None, height=None) -> bytes:
        return IMAGE


class FakePlayer(MediaPlayerEntity):
    """Resolves media sources like real players (cast, ...) do."""

    _attr_name = "tv"
    _attr_supported_features = MediaPlayerEntityFeature.PLAY_MEDIA
    played: list[str] = []

    async def async_play_media(self, media_type, media_id, **kwargs) -> None:
        self.played.append((await media_source.async_resolve_media(self.hass, media_id, self.entity_id)).url)


async def _token(hass: HomeAssistant, user) -> str:
    refresh = await hass.auth.async_create_refresh_token(user, "https://example.com/")
    return hass.auth.async_create_access_token(refresh)


@pytest.fixture
async def setup(hass: HomeAssistant, hass_admin_user):
    """Two cameras, a restricted user (sees one) and an ordinary user."""
    assert await async_setup_component(hass, "camera", {})
    assert await async_setup_component(hass, "media_source", {})
    assert await async_setup_component(hass, "media_player", {})
    await hass.data[DATA_COMPONENT].async_add_entities([FakeCamera("allowed"), FakeCamera("denied")])
    await hass.data[PLAYERS].async_add_entities([FakePlayer()])

    kid = await hass.auth.async_create_user("kid", group_ids=[GROUP_ID_USER])
    plain = await hass.auth.async_create_user("plain", group_ids=[GROUP_ID_USER])
    entry = MockConfigEntry(domain=DOMAIN, title="Access Roles", subentries_data=[{
        "data": {CONF_USERS: [kid.id], CONF_READ_ENTITIES: [ALLOWED], CONF_CONTROL_ENTITIES: [PLAYER]},
        "subentry_type": SUBENTRY_ROLE, "title": "Kid", "unique_id": None,
    }])
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert not kid.permissions.check_entity(DENIED, "read")
    assert kid.permissions.check_entity(ALLOWED, "read")
    return {"kid": kid, "plain": plain}


@pytest.mark.parametrize("path", ["/api/camera_proxy/{}", "/api/camera_proxy_stream/{}?interval=1"])
async def test_http_views(hass: HomeAssistant, setup, hass_client, hass_access_token, path) -> None:
    async def status(token: str, entity_id: str) -> int:
        client = await hass_client(token)
        resp = await client.get(path.format(entity_id))
        status = resp.status
        resp.close()
        return status

    kid = await _token(hass, setup["kid"])
    plain = await _token(hass, setup["plain"])
    assert await status(kid, DENIED) == HTTPStatus.FORBIDDEN
    assert await status(kid, ALLOWED) == HTTPStatus.OK
    assert await status(hass_access_token, DENIED) == HTTPStatus.OK  # administrator
    assert await status(plain, DENIED) == HTTPStatus.OK  # user without a role


async def test_signed_path(hass: HomeAssistant, setup, hass_client_no_auth) -> None:
    """Signed URLs (as media_source hands out) carry the user that signed them."""
    refresh = await hass.auth.async_create_refresh_token(setup["kid"], "https://example.com/")
    client = await hass_client_no_auth()
    for entity_id, expected in ((DENIED, HTTPStatus.FORBIDDEN), (ALLOWED, HTTPStatus.OK)):
        path = async_sign_path(hass, f"/api/camera_proxy/{entity_id}", timedelta(minutes=1),
                               refresh_token_id=refresh.id)
        resp = await client.get(path)
        assert resp.status == expected


async def test_access_token_only(hass: HomeAssistant, setup, hass_client_no_auth,
                                 hass_ws_client) -> None:
    """The camera's own token (entity_picture) has no user and keeps working."""
    camera = hass.data[DATA_COMPONENT].get_entity(DENIED)
    client = await hass_client_no_auth()
    resp = await client.get(f"/api/camera_proxy/{DENIED}?token={camera.access_tokens[-1]}")
    assert resp.status == HTTPStatus.OK
    assert await resp.read() == IMAGE
    resp = await client.get(f"/api/camera_proxy/{DENIED}?token=wrong")
    assert resp.status == HTTPStatus.FORBIDDEN
    # The token is only in the camera's state, which the restricted user cannot read.
    ws = await hass_ws_client(hass, await _token(hass, setup["kid"]))
    await ws.send_json_auto_id({"type": "get_states"})
    states = (await ws.receive_json())["result"]
    assert [s["entity_id"] for s in states if s["entity_id"].startswith("camera.")] == [ALLOWED]


async def test_websocket(hass: HomeAssistant, setup, hass_ws_client, hass_access_token) -> None:
    kid = await hass_ws_client(hass, await _token(hass, setup["kid"]))
    admin = await hass_ws_client(hass, hass_access_token)

    async def error(ws, msg: dict) -> str | None:
        await ws.send_json_auto_id(msg)
        result = await ws.receive_json()
        return None if result["success"] else result["error"]["code"]

    for msg in (
        {"type": "camera/webrtc/offer", "entity_id": "{}", "offer": "v=0"},
        {"type": "camera/webrtc/candidate", "entity_id": "{}", "session_id": "x",
         "candidate": {"candidate": "c"}},
        {"type": "camera/webrtc/get_client_config", "entity_id": "{}"},
        {"type": "media_source/resolve_media", "media_content_id": "media-source://camera/{}"},
    ):
        denied = {k: v.format(DENIED) if isinstance(v, str) else v for k, v in msg.items()}
        allowed = {k: v.format(ALLOWED) if isinstance(v, str) else v for k, v in msg.items()}
        assert await error(kid, denied) == "unauthorized", msg["type"]
        # Allowed camera / administrator: passed on to Home Assistant (which may
        # still refuse, e.g. this camera has no WebRTC), not refused by the role.
        assert await error(kid, allowed) != "unauthorized", msg["type"]
        assert await error(admin, denied) != "unauthorized", msg["type"]

    await kid.send_json_auto_id({"type": "media_source/resolve_media",
                                 "media_content_id": f"media-source://camera/{ALLOWED}"})
    assert (await kid.receive_json())["result"]["url"].startswith(f"/api/camera_proxy_stream/{ALLOWED}?authSig=")

    # Other media sources are not affected.
    assert await error(kid, {"type": "media_source/resolve_media",
                             "media_content_id": "media-source://media_source/local/x.mp3"}) != "unauthorized"


async def test_media_browse(hass: HomeAssistant, setup, hass_ws_client, hass_access_token) -> None:
    """Browsing cameras lists only the allowed ones."""
    async def cameras(token: str) -> list[str]:
        ws = await hass_ws_client(hass, token)
        await ws.send_json_auto_id({"type": "media_source/browse_media",
                                    "media_content_id": "media-source://camera"})
        result = (await ws.receive_json())["result"]
        return sorted(c["media_content_id"].rsplit("/", 1)[1] for c in result["children"])

    assert await cameras(await _token(hass, setup["kid"])) == [ALLOWED]
    assert await cameras(hass_access_token) == [ALLOWED, DENIED]


async def test_play_media(hass: HomeAssistant, setup, hass_ws_client, hass_access_token) -> None:
    """A player the user controls cannot be used to show a camera the user may not see."""
    async def play(token: str, entity_id: str) -> str | None:
        ws = await hass_ws_client(hass, token)
        await ws.send_json_auto_id({
            "type": "call_service", "domain": "media_player", "service": "play_media",
            "target": {"entity_id": PLAYER},
            "service_data": {"media_content_id": f"media-source://camera/{entity_id}",
                             "media_content_type": "video"}})
        result = await ws.receive_json()
        # call_service reports Unauthorized as home_assistant_error, message "Unauthorized".
        return None if result["success"] else result["error"]["message"]

    FakePlayer.played.clear()
    kid = await _token(hass, setup["kid"])
    assert await play(kid, DENIED) == "Unauthorized"
    assert FakePlayer.played == []
    assert await play(kid, ALLOWED) is None
    assert await play(hass_access_token, DENIED) is None
    assert [u.split("?")[0] for u in FakePlayer.played] == [
        f"/api/camera_proxy_stream/{ALLOWED}", f"/api/camera_proxy_stream/{DENIED}"]
    # Without a user (automations, voice satellites) nothing changes.
    url = (await media_source.async_resolve_media(hass, f"media-source://camera/{DENIED}", None)).url
    assert url.startswith(f"/api/camera_proxy_stream/{DENIED}")


async def test_play_media_context(hass: HomeAssistant, setup) -> None:
    """Service calls without a WebSocket connection or request: the call's context decides."""
    async def play(context: Context, entity_id: str) -> None:
        await hass.services.async_call(
            "media_player", "play_media",
            {"entity_id": PLAYER, "media_content_id": f"media-source://camera/{entity_id}",
             "media_content_type": "video"}, blocking=True, context=context)

    FakePlayer.played.clear()
    kid = Context(user_id=setup["kid"].id)
    with pytest.raises(Unauthorized):
        await play(kid, DENIED)
    assert FakePlayer.played == []
    await play(kid, ALLOWED)
    # No user anywhere (an automation): unchanged.
    await play(Context(), DENIED)
    assert [u.split("?")[0] for u in FakePlayer.played] == [
        f"/api/camera_proxy_stream/{ALLOWED}", f"/api/camera_proxy_stream/{DENIED}"]


async def test_unknown_context_user(hass: HomeAssistant, setup) -> None:
    """A context user that cannot be looked up is refused, not treated as no user."""
    player = hass.data[PLAYERS].get_entity(PLAYER)
    player.async_set_context(Context(user_id="0123456789abcdef"))
    with pytest.raises(Unauthorized):
        await media_source.async_resolve_media(hass, f"media-source://camera/{ALLOWED}", PLAYER)
    # The same call for a context without a user goes through.
    player.async_set_context(Context())
    await media_source.async_resolve_media(hass, f"media-source://camera/{DENIED}", PLAYER)


async def test_nothing_missing(hass: HomeAssistant, setup) -> None:
    missing = hass.data["access_roles_guard"].missing()
    assert "/api/camera_proxy" not in missing
    assert "media-source://camera" not in missing
