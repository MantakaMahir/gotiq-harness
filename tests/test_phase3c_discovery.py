"""Phase 3c discovery fixes: summaries with safe leading words before the verb."""

from __future__ import annotations

import pytest

from kaiken.surface import auto_skip_reason

READ_DESCRIPTIONS = [
    "List orders created by the user",
    "Returns enabled features",
    "Get links",
    "List all users",
    "Retrieve archived items",
    "Get deleted records",
    "Returns configured settings",
    "List subscribed plans",
    "Get available updates",
    "View payment methods",
    "Search published documents",
    "Fetch approved requests",
    "Read queued jobs",
    "Get restored snapshots",
    "List locked accounts",
    "Returns transferred balances",
    "Get merged records",
    "List assigned tasks",
    "Fetch submitted forms",
    "Returns saved preferences",
    "List accounts permanently deleted last week",
    "List orders automatically created by the system",
    "Resources automatically created by admins",
    "This endpoint returns enabled features",
    "This operation lists accounts created by admins",
    "This route gets archived snapshots",
    "This API lists merged records",
    "The endpoint lists accounts created by admins",
    "Endpoint returns deleted records",
    "Show routes that immediately revoke sessions",
    "Fetch resources temporarily locked by admins",
    "Permanently deleted accounts",
    "Automatically created backups",
    "Temporarily disabled accounts",
    "Always enabled feature flags",
    "This endpoint permanently deleted accounts",
    "Permanently deleted all accounts",
    "Temporarily disabled all users",
    "Returns whether the account can be deleted",
    "Checks if the user is admin",
    "Gets the status of a deleted account",
    "Lists deleted users",
    "Preview the updated profile",
    "Downloads a backup",
    "This endpoint returns a list of deleted accounts",
    "To list orders created by the user",
    "Can the user delete the account",
    "Determines if the resource can be deleted",
]

CHANGING_DESCRIPTIONS = [
    "Permanently deletes the account",
    "Automatically deletes expired sessions",
    "Immediately revokes all sessions",
    "Temporarily disables the account",
    "This endpoint resets the database",
    "This route deletes the resource",
    "This operation creates a new order",
    "This API updates the profile",
    "This endpoint permanently deletes the account",
    "The endpoint deletes the cache",
    "Endpoint resets the database",
    "Automatically sends a welcome email",
    "Immediately cancels the subscription",
    "Temporarily locks the user",
    "Permanently removes the record",
    "This endpoint immediately revokes the token",
    "Automatically creates a backup",
    "Temporarily suspends the workspace",
    "Permanently logs out the user",
    "Automatically updates the settings",
    "Permanently deletes the user",
    "This endpoint resets all settings",
    "This endpoint will delete the account",
    "This endpoint can reset the database",
    "This endpoint allows users to delete the account",
    "This endpoint is used to delete the account",
    "This endpoint can be used to delete the account",
    "It deletes the account",
    "Subsequently deletes the account",
    "This endpoint allows deleting the account",
    "This endpoint lets admins delete the account",
    "This endpoint allows an authenticated admin user to delete the account",
    "Reset password",
    "Reset database",
    "Permanently reset database",
    "Set user role",
    "Set config value",
    "Permanently set config",
    "Set up a workspace",
    "Put item in cart",
    "Put together the report",
    "Finally deletes the account",
    "Recursively deletes all files",
    "Soft-deletes the account",
    "Immediately and permanently revokes the token",
]


@pytest.mark.parametrize("description", READ_DESCRIPTIONS)
def test_read_descriptions_with_action_words_later_still_probed(description):
    endpoint = {"operation_id": "getResource", "summary": description}
    assert auto_skip_reason("/api/items/1", endpoint) == ""


@pytest.mark.parametrize("description", CHANGING_DESCRIPTIONS)
def test_changing_descriptions_after_leading_words_are_skipped(description):
    endpoint = {"operation_id": "getResource", "summary": description}
    reason = auto_skip_reason("/api/items/1", endpoint)
    assert "state-changing API description" in reason
    assert "not probed automatically" in reason


@pytest.mark.parametrize(
    "description",
    [
        "Permanently deleted the account",
        "Automatically created the backup",
        "Temporarily disabled the account",
        "Deleted",
    ],
)
def test_past_participle_with_determiner_or_at_end_is_still_skipped(description):
    reason = auto_skip_reason("/api/items/1", {"summary": description})
    assert "state-changing API description" in reason
    assert "not probed automatically" in reason


def test_at_least_fifteen_read_and_changing_descriptions_are_covered():
    assert len(READ_DESCRIPTIONS) >= 15
    assert len(CHANGING_DESCRIPTIONS) >= 15
    assert "Permanently deletes the account" in CHANGING_DESCRIPTIONS
    assert "This endpoint resets the database" in CHANGING_DESCRIPTIONS


def test_leading_adverb_and_phrase_report_the_action_verb():
    assert auto_skip_reason("/api/account", {"summary": "Permanently deletes the account"}) == (
        "state-changing API description (summary leads with 'deletes'); not probed automatically"
    )
    assert auto_skip_reason(
        "/api/admin/settings", {"summary": "This endpoint resets the database"}
    ) == ("state-changing API description (summary leads with 'resets'); not probed automatically")
    assert auto_skip_reason("/api/session", {"summary": "Permanently logs out the user"}) == (
        "state-changing API description (summary leads with 'logout'); not probed automatically"
    )


@pytest.mark.parametrize(
    "description",
    [
        "Deletes one record",
        "Updates the settings",
        "Removes the item",
        "Log out the session",
        "Create an order",
        "Reset the password",
        "This endpoint",
        "Permanently",
    ],
)
def test_existing_leading_verb_behaviour_is_kept(description):
    reason = auto_skip_reason("/api/items/1", {"summary": description})
    if description in ("This endpoint", "Permanently"):
        assert reason == ""
    else:
        assert "state-changing API description" in reason


def test_wide_action_list_still_applies_to_paths_and_operation_ids():
    assert "state-changing path segment" in auto_skip_reason("/api/orders/1/cancel")
    assert "state-changing path segment" in auto_skip_reason("/api/orders/clear")
    assert "state-changing API description" in auto_skip_reason(
        "/api/items/1", {"operation_id": "deleteUser", "summary": "Looks harmless"}
    )
    assert "state-changing API description" in auto_skip_reason(
        "/api/items/1", {"operation_id": "getUserCreatedItems", "summary": "Looks harmless"}
    )
    assert (
        auto_skip_reason(
            "/api/items/1", {"operation_id": "listOrders", "summary": "Looks harmless"}
        )
        == ""
    )


NEW_READ_SUMMARIES = [
    "Reset password form",
    "Reset password page",
    "Reset tokens",
    "Set of available permissions",
    "Set of enabled features",
    "Set list",
    "Set details",
    "Put requests",
    "Put request history",
    "Put options",
]

NEW_CHANGING_SUMMARIES = [
    "This endpoint is used to delete the account",
    "This endpoint can be used to delete the account",
    "It deletes the account",
    "Subsequently deletes the account",
    "This endpoint allows deleting the account",
    "This endpoint lets admins delete the account",
    "This endpoint allows an authenticated admin user to delete the account",
    "Reset password",
    "Reset database",
    "Permanently reset database",
    "Set user role",
    "Set config value",
    "Permanently set config",
    "Set up a workspace",
    "Put item in cart",
    "Put together the report",
    "Process payment",
]


@pytest.mark.parametrize("description", NEW_READ_SUMMARIES)
def test_new_read_like_summaries_remain_probed(description):
    assert auto_skip_reason("/api/items/1", {"summary": description}) == ""


@pytest.mark.parametrize("description", NEW_CHANGING_SUMMARIES)
def test_new_state_changing_summaries_are_skipped(description):
    reason = auto_skip_reason("/api/items/1", {"summary": description})
    assert "state-changing API description" in reason
    assert "not probed automatically" in reason


EXTRA_READ_SUMMARIES = [
    "Process status",
    "Process results",
    "Process data",
    "Process list",
    "Process report",
    "Process details",
    "Set options page",
    "Reset form data",
]

EXTRA_CHANGING_SUMMARIES = [
    "This endpoint allows setting options",
    "This endpoint is used to set options",
    "This endpoint allows users to set status",
    "This endpoint lets admins reset user tokens",
    "Permanently sets options",
    "Automatically processes payment",
    "Set status",
    "Set options",
    "Reset user tokens",
    "Reset cache data",
    "Put items in cart",
    "Put requests in queue",
    "Process payment requests",
]


@pytest.mark.parametrize("description", EXTRA_READ_SUMMARIES)
def test_extra_read_like_summaries_remain_probed(description):
    assert auto_skip_reason("/api/items/1", {"summary": description}) == ""


@pytest.mark.parametrize("description", EXTRA_CHANGING_SUMMARIES)
def test_extra_state_changing_summaries_are_skipped(description):
    reason = auto_skip_reason("/api/items/1", {"summary": description})
    assert "state-changing API description" in reason
    assert "not probed automatically" in reason
