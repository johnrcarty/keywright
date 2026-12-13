"""Permission editors must explain the scope of standing rules."""
import httpx
from sqlalchemy import select

from keywright_server.models import Policy, Resource


async def test_collection_creation_warns_about_standing_allows(live_server, db):
    db.add(Policy(pattern="mcp/**", effect="allow", agent_id=None))
    await db.commit()
    async with httpx.AsyncClient(base_url=live_server, headers={"Origin": live_server}, follow_redirects=True) as http:
        await http.post("/ui/login", data={"password": "adminpass123"})
        form = await http.get("/ui/knowledge", params={"browse": "true"})
        created = await http.post("/ui/knowledge/collections", data={"name": "Guides"})
        collection = await db.scalar(select(Resource).where(Resource.name == "Guides"))
        assert collection and collection.default_mode == "locked"
        sharing = await http.get("/ui/knowledge", params={"collection": collection.id, "tab": "sharing"})
        assert "<td>Allowed</td>" in sharing.text
        for page in (form, created):
            assert "blocked by default" in page.text and "standing allow rules" in page.text
        assert "Agent access starts blocked" not in form.text
        assert "blocked until you share" not in created.text


async def test_host_permissions_explain_alternate_accounts(live_server, db):
    host = Resource(kind="ssh", name="Docs", config={"host": "docs.example", "user": "editor"})
    db.add(host)
    await db.commit()
    async with httpx.AsyncClient(base_url=live_server, headers={"Origin": live_server}) as http:
        await http.post("/ui/login", data={"password": "adminpass123"})
        page = await http.get("/ui/access", params={"resource": host.id})
        assert "default SSH account <code>editor</code>" in page.text
        assert "alternate accounts" in page.text and "separate user permission" in page.text
        assert "ssh/Docs/user/&lt;account&gt;" in page.text
