from mempalace import mcp_server
from mempalace.security.tool_categories import TOOL_CATEGORIES, validate_tool_category_coverage


def test_every_mcp_tool_has_exactly_one_category():
    validate_tool_category_coverage(mcp_server.TOOLS.keys())
    assert set(TOOL_CATEGORIES) == set(mcp_server.TOOLS)
