"""
API routes for virtual MCP server management.

Provides CRUD endpoints for virtual servers that aggregate tools
from multiple backend MCP servers, plus a global tool catalog endpoint.
"""

import logging
import re
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Path,
    Query,
    Request,
    status,
)
from pydantic import BaseModel

from ..audit.context import set_audit_action
from ..auth.asset_permissions import (
    MANAGE_ALL_VIRTUAL_SERVER_PERMISSION,
    can_manage_all_virtual_servers,
    can_view_all,
)
from ..auth.csrf import verify_csrf_token_flexible
from ..auth.dependencies import nginx_proxied_auth
from ..auth.privileged_constants import ADMIN_GROUP_MARKERS
from ..exceptions import (
    VirtualServerAlreadyExistsError,
    VirtualServerNotFoundError,
    VirtualServerServiceError,
    VirtualServerValidationError,
)
from ..schemas.virtual_server_models import (
    CreateVirtualServerRequest,
    ToggleVirtualServerRequest,
    UpdateVirtualServerRequest,
    VirtualServerConfig,
)
from ..services.tool_catalog_service import get_tool_catalog_service
from ..services.virtual_server_service import get_virtual_server_service
from ..services.visibility import (
    user_can_access_server_from_doc,
    user_can_list_virtual_server,
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s,p%(process)s,{%(filename)s:%(lineno)d},%(levelname)s,%(message)s",
)
logger = logging.getLogger(__name__)


router = APIRouter()


# UI-permission keys that make the caller a virtual-server manager. Holding any
# of them (as a non-admin) widens READ access to the virtual servers that caller
# created -- without it they could publish a virtual server they then could not
# see, edit or delete. Held separately from ``ADMIN_GROUP_MARKERS`` on purpose:
# managing virtual servers is not registry administration.
_VIRTUAL_SERVER_MANAGEMENT_ACTIONS: tuple[str, ...] = (
    "create_virtual_server",
    "modify_virtual_server",
    "delete_virtual_server",
)


def _is_registry_admin(
    user_context: dict,
) -> bool:
    """Return True when the caller is a genuine registry administrator.

    Admin is the derived ``is_admin`` signal or explicit membership of an
    administrator group/scope (``ADMIN_GROUP_MARKERS``, the same source the auth
    server uses so the two cannot drift).

    A per-server ``*/execute`` scope (surfaced as ``can_modify_servers``) is
    deliberately NOT treated as admin-equivalent here: holding execute on one
    backend must not count as registry administration.
    """
    if user_context.get("is_admin"):
        return True

    claimed = set(user_context.get("groups") or []) | set(user_context.get("scopes") or [])
    return bool(ADMIN_GROUP_MARKERS & claimed)


def _virtual_server_owner(
    user_context: dict,
) -> str:
    """Return the username whose own virtual servers a scoped manager may read.

    Empty when the caller is not a scoped manager: a registry admin needs no
    ownership fallback (they already pass every grant check), and an ordinary
    user gets none (so nothing widens for them).

    Args:
        user_context: Authenticated user context.

    Returns:
        The caller's username when they hold a virtual-server management
        permission and are not an admin, else ``""``.
    """
    if _is_registry_admin(user_context):
        return ""

    permissions = user_context.get("ui_permissions") or {}
    if not any(permissions.get(action) for action in _VIRTUAL_SERVER_MANAGEMENT_ACTIONS):
        return ""
    return user_context.get("username") or ""


def _require_virtual_server_action(
    user_context: dict,
    action: str,
    normalized_path: str | None = None,
) -> bool:
    """Gate a virtual-server write on that action's own permission.

    Virtual server CRUD aggregates tools from other backends, so it is not
    implied by holding a per-server grant: the caller must either be a registry
    administrator or explicitly hold ``action`` in its UI permissions. Callers
    that mutate an existing virtual server must additionally pass
    :func:`_require_owner_or_admin`, and callers that (re)declare mappings must
    pass :func:`_require_backend_access`. Authorization fails closed.

    Args:
        user_context: Authenticated user context.
        action: UI-permission key for the operation (e.g. ``create_virtual_server``).
        normalized_path: Target path for path-scoped grants. If omitted, any
            non-empty grant for the action is accepted.

    Returns:
        True when the caller is a registry administrator (owner-only checks are
        skipped for that caller).

    Raises:
        HTTPException: 403 if the caller is neither admin nor holder of ``action``.
    """
    is_admin = _is_registry_admin(user_context)
    permissions = (user_context.get("ui_permissions") or {}).get(action) or []

    if not is_admin and not _virtual_server_grant_matches(permissions, normalized_path):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Virtual server permission required: {action}",
        )
    return is_admin


def _virtual_server_grant_matches(
    grants: object,
    normalized_path: str | None,
) -> bool:
    """Return whether a virtual-server grant covers the target path.

    ``all`` and ``*`` are accepted as whole-family grants. Other values are
    matched as exact virtual-server paths after trimming a leading slash.
    Invalid grant shapes fail closed.
    """
    if not isinstance(grants, list):
        return False
    if normalized_path is None:
        return bool(grants)
    target = normalized_path.strip("/")
    for grant in grants:
        if not isinstance(grant, str):
            continue
        value = grant.strip()
        if value in {"all", "*"}:
            return True
        if value.strip("/") == target:
            return True
    return False


def _require_owner_or_admin(
    user_context: dict,
    config: VirtualServerConfig,
    *,
    allow_cross_owner: bool = False,
) -> None:
    """Restrict a non-admin mutation to the virtual server they created.

    Holding ``modify_virtual_server`` says the caller may manage virtual
    servers, not anybody's. Without this, one grant holder could rewrite or
    delete another user's aggregation.

    ``allow_cross_owner`` is set only by routes that UPDATE a virtual server, and
    it releases the owner pin solely for a holder of
    ``manage_all_virtual_server`` -- a business manager who maintains their
    team's aggregations without becoming registry admin. Callers that DELETE or
    PUBLISH never pass it, so cross-owner management never destroys or creates
    on someone else's behalf.

    Args:
        user_context: Authenticated user context.
        config: The stored virtual server the mutation targets.
        allow_cross_owner: True only on the update/toggle routes.

    Raises:
        HTTPException: 403 if a non-admin targets someone else's virtual server.
    """
    if _is_registry_admin(user_context):
        return

    owner = config.created_by or ""
    caller = user_context.get("username") or ""
    if owner == caller:
        return
    if allow_cross_owner and can_manage_all_virtual_servers(user_context):
        logger.info(
            f"Cross-owner virtual server mutation: {caller} updating {config.path} "
            f"owned by {owner or 'nobody'} via {MANAGE_ALL_VIRTUAL_SERVER_PERMISSION}"
        )
        return
    logger.warning(
        f"User {caller or 'unknown'} denied {config.path} mutation: "
        f"owned by {owner or 'nobody'}"
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Only the creator or an administrator may manage {config.path}",
    )


def _require_backend_access(
    tool_mappings: list,
    user_context: dict,
) -> None:
    """Refuse an aggregation that pulls in backends the caller cannot reach.

    The data plane already prunes a virtual server's tools to what each caller
    may reach, so an unmappable backend is not an escalation -- but accepting it
    at write time would still let a caller probe which servers and tool names a
    private backend has, through the validation errors of a mapping that could
    never work. Requiring the caller's own access makes the grant meaningful and
    closes that probe in one check.

    Args:
        tool_mappings: Backend tool mappings about to be stored.
        user_context: Authenticated user context.

    Raises:
        HTTPException: 403 naming the first backend the caller may not access.
    """
    if _is_registry_admin(user_context):
        return

    for mapping in tool_mappings:
        backend = mapping.backend_server_path
        if not user_can_access_server_from_doc(backend, backend, user_context):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"No access to backend server '{backend}': a virtual server "
                    "may only aggregate servers you can already access"
                ),
            )


async def _load_virtual_server_or_404(
    normalized_path: str,
) -> VirtualServerConfig:
    """Fetch the stored virtual server a mutation targets, or raise 404.

    Uses 404 (not 403) for a missing record, matching the read routes' contract
    of not disclosing paths the caller cannot see.

    Args:
        normalized_path: Virtual server path (``/virtual/<slug>``).

    Returns:
        The stored virtual server configuration.

    Raises:
        HTTPException: 404 if no virtual server exists at that path.
    """
    config = await get_virtual_server_service().get_virtual_server(normalized_path)
    if not config:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Virtual server not found: {normalized_path}",
        )
    return config


def _user_can_access_virtual_server(
    user_context: dict,
    normalized_path: str,
) -> bool:
    """Check whether the user may view a specific virtual server.

    Mirrors the filter in ``list_virtual_servers`` so the detail / tools /
    rating reads (and the rate write) respect the same scope as the list:
    admins and ``list_virtual_server: ["all"]`` holders see everything;
    otherwise the path must be in the user's ``list_virtual_server`` perms.
    Without this, a user filtered out of the list could still read or rate a
    virtual server by guessing its path.

    Args:
        user_context: Authenticated user context.
        normalized_path: Virtual server path (``/virtual/<slug>``).

    Returns:
        True if the user may access the virtual server.
    """
    return user_can_list_virtual_server(user_context, normalized_path)


async def _require_virtual_server_access(
    user_context: dict,
    normalized_path: str,
    *,
    honor_view_all: bool = False,
) -> None:
    """Raise 404 if the user may not access the virtual server.

    ``honor_view_all`` is True only on READ routes (detail, tools, rating): a
    holder of the read-only ``view_all`` permission (issue #2099) passes there.
    It defaults to False so the rate write can never pick up the bypass.

    A scoped virtual-server manager also passes for a virtual server they
    created, so the grant that lets them publish one lets them manage that one.

    Uses 404 (not 403) to avoid disclosing the existence of virtual servers
    the caller is not permitted to see, matching the list-filter contract.

    Args:
        user_context: Authenticated user context.
        normalized_path: Virtual server path (``/virtual/<slug>``).
        honor_view_all: True only at read sites.

    Raises:
        HTTPException: 404 if access is denied.
    """
    if honor_view_all and can_view_all(user_context):
        return
    if _user_can_access_virtual_server(user_context, normalized_path):
        return
    if not await _owns_virtual_server(user_context, normalized_path):
        logger.warning(
            f"User {user_context.get('username', 'unknown')} denied access to "
            f"virtual server {normalized_path}"
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Virtual server not found: {normalized_path}",
        )


async def _owns_virtual_server(
    user_context: dict,
    normalized_path: str,
) -> bool:
    """Return True when the caller is a scoped manager who created this server.

    Args:
        user_context: Authenticated user context.
        normalized_path: Virtual server path (``/virtual/<slug>``).

    Returns:
        False for a non-manager or an unknown/unowned record (fails closed).
    """
    owner = _virtual_server_owner(user_context)
    if not owner:
        return False

    config = await get_virtual_server_service().get_virtual_server(normalized_path)
    return bool(config and config.created_by == owner)


_VALID_VIRTUAL_PATH_RE = re.compile(r"^/virtual/[a-z0-9]+(-[a-z0-9]+)*$")


def _normalize_virtual_path(
    raw_path: str,
) -> str:
    """Normalize and validate a virtual server path from URL path parameter.

    Rejects paths containing '..', special characters, or anything that
    doesn't match the expected /virtual/<slug> format.

    Args:
        raw_path: Raw path from URL (may not have /virtual/ prefix)

    Returns:
        Normalized path with /virtual/ prefix

    Raises:
        HTTPException: 400 if path contains invalid characters or format
    """
    if ".." in raw_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid virtual server path: path traversal not allowed",
        )

    if raw_path.startswith("/virtual/"):
        normalized = raw_path
    elif raw_path.startswith("virtual/"):
        normalized = f"/{raw_path}"
    else:
        normalized = f"/virtual/{raw_path}"

    if not _VALID_VIRTUAL_PATH_RE.match(normalized):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Invalid virtual server path: must match /virtual/<slug> "
                "where slug is lowercase alphanumeric with hyphens"
            ),
        )

    return normalized


def _create_virtual_server_path(request: CreateVirtualServerRequest) -> str:
    """Resolve the path the service will use for a create request."""
    if request.path:
        return _normalize_virtual_path(request.path)
    slug = re.sub(r"[^a-z0-9]+", "-", request.server_name.lower()).strip("-")
    slug = re.sub(r"-+", "-", slug) or "virtual-server"
    return f"/virtual/{slug}"


# --- Virtual Server CRUD Endpoints ---
# NOTE: Route order matters! Sub-resource routes (tools, toggle) must be
# declared before the catch-all {vs_path:path} GET route to avoid the
# :path parameter consuming "tools" or "toggle" as part of the path.


@router.get(
    "/virtual-servers",
    response_model=dict,
    summary="List all virtual servers",
)
async def list_virtual_servers(
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
) -> dict:
    """List all virtual servers with summary information."""
    service = get_virtual_server_service()
    all_servers = await service.list_virtual_servers()

    # Filter based on list_virtual_server permission. ONE canonical gate: the
    # per-path helper, so a new bypass (manage_all_virtual_server) lands on the
    # list and the detail route together instead of drifting apart.
    owner = _virtual_server_owner(user_context)
    filtered_servers = [
        s
        for s in all_servers
        if user_can_list_virtual_server(user_context, s.path, honor_view_all=True)
        or (owner and s.created_by == owner)
    ]

    logger.info(
        f"Returning {len(filtered_servers)} virtual servers for user "
        f"{user_context.get('username', 'unknown')} (filtered from {len(all_servers)} total)"
    )
    return {
        "virtual_servers": [s.model_dump(mode="json") for s in filtered_servers],
        "total_count": len(filtered_servers),
    }


@router.get(
    "/virtual-servers/{vs_path:path}/tools",
    response_model=dict,
    summary="List resolved tools for a virtual server",
)
async def get_virtual_server_tools(
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    vs_path: str = Path(..., description="Virtual server path"),
) -> dict:
    """Get the resolved tool list for a virtual server.

    Returns all tools with their final names, sources, and metadata.
    """
    normalized = _normalize_virtual_path(vs_path)
    await _require_virtual_server_access(user_context, normalized, honor_view_all=True)
    service = get_virtual_server_service()

    try:
        tools = await service.resolve_tools(normalized, user_context=user_context)
        return {
            "path": normalized,
            "tools": [t.model_dump(mode="json") for t in tools],
            "total_count": len(tools),
        }
    except VirtualServerNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Virtual server not found: {normalized}",
        )


# --- Rating Endpoints (must be before catch-all GET) ---


class RatingRequest(BaseModel):
    """Request model for rating a virtual server."""

    rating: int


@router.post(
    "/virtual-servers/{vs_path:path}/rate",
    response_model=dict,
    summary="Rate a virtual server",
)
async def rate_virtual_server(
    http_request: Request,
    rating_request: RatingRequest,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    vs_path: str = Path(..., description="Virtual server path"),
    _csrf: Annotated[None, Depends(verify_csrf_token_flexible)] = None,
) -> dict:
    """Submit or update a rating for a virtual server.

    Requires authentication. Each user can have one rating per server.
    """
    normalized = _normalize_virtual_path(vs_path)
    await _require_virtual_server_access(user_context, normalized)
    username = user_context.get("username", "anonymous")

    set_audit_action(
        http_request,
        "rate",
        "virtual_server",
        resource_id=normalized,
        description=f"Rate virtual server with {rating_request.rating} stars",
    )

    service = get_virtual_server_service()

    try:
        result = await service.rate_virtual_server(
            path=normalized,
            username=username,
            rating=rating_request.rating,
        )
        return result
    except VirtualServerNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Virtual server not found: {normalized}",
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )


@router.get(
    "/virtual-servers/{vs_path:path}/rating",
    response_model=dict,
    summary="Get virtual server rating",
)
async def get_virtual_server_rating(
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    vs_path: str = Path(..., description="Virtual server path"),
) -> dict:
    """Get rating information for a virtual server."""
    normalized = _normalize_virtual_path(vs_path)
    await _require_virtual_server_access(user_context, normalized, honor_view_all=True)
    service = get_virtual_server_service()

    try:
        return await service.get_virtual_server_rating(normalized)
    except VirtualServerNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Virtual server not found: {normalized}",
        )


@router.get(
    "/virtual-servers/{vs_path:path}",
    response_model=VirtualServerConfig,
    summary="Get a virtual server by path",
)
async def get_virtual_server(
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    vs_path: str = Path(..., description="Virtual server path"),
) -> VirtualServerConfig:
    """Get detailed configuration for a virtual server."""
    normalized = _normalize_virtual_path(vs_path)
    await _require_virtual_server_access(user_context, normalized, honor_view_all=True)
    service = get_virtual_server_service()
    config = await service.get_virtual_server(normalized)

    if not config:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Virtual server not found: {normalized}",
        )

    return config


@router.post(
    "/virtual-servers",
    response_model=VirtualServerConfig,
    status_code=status.HTTP_201_CREATED,
    summary="Create a virtual server",
)
async def create_virtual_server(
    http_request: Request,
    request: CreateVirtualServerRequest,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    _csrf: Annotated[None, Depends(verify_csrf_token_flexible)] = None,
) -> VirtualServerConfig:
    """Create a new virtual MCP server.

    Requires registry admin or the ``create_virtual_server`` permission, and (for
    a non-admin) access to every backend being aggregated.
    """
    requested_path = _create_virtual_server_path(request)
    _require_virtual_server_action(
        user_context,
        "create_virtual_server",
        requested_path,
    )
    _require_backend_access(request.tool_mappings, user_context)

    set_audit_action(
        http_request,
        "create",
        "virtual_server",
        resource_id=request.server_name,
        description=f"Create virtual server '{request.server_name}'",
    )

    service = get_virtual_server_service()
    created_by = user_context.get("username")

    try:
        config = await service.create_virtual_server(
            request=request,
            created_by=created_by,
        )
        logger.info(
            f"Created virtual server '{config.server_name}' at {config.path} by {created_by}"
        )
        return config

    except VirtualServerAlreadyExistsError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(e),
        )
    except VirtualServerValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except VirtualServerServiceError as e:
        logger.error(f"Failed to create virtual server: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create virtual server",
        )


@router.put(
    "/virtual-servers/{vs_path:path}",
    response_model=VirtualServerConfig,
    summary="Update a virtual server",
)
async def update_virtual_server(
    http_request: Request,
    request: UpdateVirtualServerRequest,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    vs_path: str = Path(..., description="Virtual server path"),
    _csrf: Annotated[None, Depends(verify_csrf_token_flexible)] = None,
) -> VirtualServerConfig:
    """Update an existing virtual MCP server.

    Requires registry admin or the ``modify_virtual_server`` permission; a
    non-admin may only update a virtual server they created, unless they hold
    ``manage_all_virtual_server``.
    """
    normalized = _normalize_virtual_path(vs_path)
    _require_virtual_server_action(user_context, "modify_virtual_server", normalized)
    existing = await _load_virtual_server_or_404(normalized)
    _require_owner_or_admin(user_context, existing, allow_cross_owner=True)
    if request.tool_mappings is not None:
        _require_backend_access(request.tool_mappings, user_context)

    set_audit_action(
        http_request,
        "update",
        "virtual_server",
        resource_id=normalized,
        description=f"Update virtual server at {normalized}",
    )

    service = get_virtual_server_service()

    try:
        config = await service.update_virtual_server(
            path=normalized,
            request=request,
        )

        if not config:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Virtual server not found: {normalized}",
            )

        return config

    except VirtualServerNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Virtual server not found: {normalized}",
        )
    except VirtualServerValidationError as e:
        logger.error(f"Virtual server validation error: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except VirtualServerServiceError as e:
        logger.error(f"Failed to update virtual server: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to update virtual server",
        )


@router.delete(
    "/virtual-servers/{vs_path:path}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a virtual server",
)
async def delete_virtual_server(
    http_request: Request,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    vs_path: str = Path(..., description="Virtual server path"),
    _csrf: Annotated[None, Depends(verify_csrf_token_flexible)] = None,
) -> None:
    """Delete a virtual MCP server.

    Requires registry admin or the ``delete_virtual_server`` permission; a
    non-admin may only delete a virtual server they created.
    """
    normalized = _normalize_virtual_path(vs_path)
    _require_virtual_server_action(user_context, "delete_virtual_server", normalized)
    existing = await _load_virtual_server_or_404(normalized)
    _require_owner_or_admin(user_context, existing)

    set_audit_action(
        http_request,
        "delete",
        "virtual_server",
        resource_id=normalized,
        description=f"Delete virtual server at {normalized}",
    )

    service = get_virtual_server_service()

    try:
        success = await service.delete_virtual_server(normalized)
        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Virtual server not found: {normalized}",
            )
    except VirtualServerNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Virtual server not found: {normalized}",
        )


@router.post(
    "/virtual-servers/{vs_path:path}/toggle",
    response_model=dict,
    summary="Toggle virtual server enabled state",
)
async def toggle_virtual_server(
    http_request: Request,
    request: ToggleVirtualServerRequest,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    vs_path: str = Path(..., description="Virtual server path"),
    _csrf: Annotated[None, Depends(verify_csrf_token_flexible)] = None,
) -> dict:
    """Enable or disable a virtual MCP server.

    Requires registry admin or the ``modify_virtual_server`` permission; a
    non-admin may only toggle a virtual server they created, unless they hold
    ``manage_all_virtual_server``.
    Enabling triggers nginx configuration regeneration.
    """
    normalized = _normalize_virtual_path(vs_path)
    _require_virtual_server_action(user_context, "modify_virtual_server", normalized)
    existing = await _load_virtual_server_or_404(normalized)
    _require_owner_or_admin(user_context, existing, allow_cross_owner=True)

    set_audit_action(
        http_request,
        "toggle",
        "virtual_server",
        resource_id=normalized,
        description=f"Toggle virtual server to {request.enabled}",
    )

    service = get_virtual_server_service()

    try:
        success = await service.toggle_virtual_server(
            path=normalized,
            enabled=request.enabled,
        )

        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Virtual server not found: {normalized}",
            )

        return {"path": normalized, "is_enabled": request.enabled}

    except VirtualServerNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Virtual server not found: {normalized}",
        )
    except VirtualServerValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )


# --- Tool Catalog Endpoint ---


@router.get(
    "/tool-catalog",
    response_model=dict,
    summary="Browse all available tools across servers",
)
async def get_tool_catalog(
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    server_path: str | None = Query(
        None,
        description="Filter by server path",
    ),
) -> dict:
    """Get the global tool catalog from all enabled MCP servers.

    Returns tools the authenticated user has access to, filtered by
    their scopes. Includes source server, description, input schema,
    and available versions.
    """
    service = get_tool_catalog_service()
    # The service enforces the canonical scope-based server-access check
    # (user_can_access_server_from_doc) so the catalog only exposes tools
    # from servers this caller may access. Admin / wildcard grants are
    # handled inside that helper, matching /api/servers.
    catalog = await service.get_tool_catalog(
        server_path_filter=server_path,
        user_context=user_context,
    )

    # Group by server for convenience
    servers: dict[str, list[dict]] = {}
    for entry in catalog:
        server_key = entry.server_path
        if server_key not in servers:
            servers[server_key] = []
        servers[server_key].append(entry.model_dump(mode="json"))

    return {
        "tools": [e.model_dump(mode="json") for e in catalog],
        "total_count": len(catalog),
        "server_count": len(servers),
        "by_server": servers,
    }
