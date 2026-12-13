"""Admin knowledge publishing and proposal review; agent access stays behind MCP policy."""
import difflib
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote, urlencode, urlsplit

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from markdown_it import MarkdownIt
from markupsafe import Markup
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from .. import audit, events, knowledge_graph, knowledge_index, tool_access
from .. import knowledge as k
from ..db import session
from ..models import Agent, Policy, Resource, now
from . import auth
from .admin import redirect, render
from .security import require_same_origin

router = APIRouter(dependencies=[Depends(require_same_origin), Depends(auth.require_admin)])


@router.get("/ui/knowledge/graph")
async def graph_page(request: Request, collection: str = "", document: str = "",
                     depth: int = Query(1, ge=1, le=3)):
    async with session() as db:
        collections = list(await db.scalars(select(Resource).where(
            Resource.kind == "mcp", Resource.config["adapter"].as_string() == "knowledge").order_by(Resource.name)))
        if collection and collection not in {res.id for res in collections}:
            return redirect("/ui/knowledge", "Collection not found.")
    return render(request, "knowledge_graph.html", collections=collections, collection=collection,
                  document=document, depth=depth)


@router.get("/ui/knowledge/graph/data")
async def graph_data(collection: str = "", document: str = "", depth: int = Query(1, ge=1, le=3),
                     limit: int = Query(500, ge=1, le=500)):
    try:
        async with session() as db:
            result = await knowledge_graph.snapshot(db, collection or None, document_id=document or None,
                                                    depth=depth, limit=limit)
            await audit.record(db, tool="knowledge.graph", decision="read",
                               detail={"collection": collection or "all", "document": document, "depth": depth})
        return JSONResponse(result)
    except k.KnowledgeError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)


@router.get("/ui/knowledge/graph/preview/{did}")
async def graph_preview(did: str):
    async with session() as db:
        doc = await db.get(k.Document, did)
        if not doc:
            return JSONResponse({"error": "Document not found."}, status_code=404)
        try:
            data = await k.get_document(db, doc.resource_id, did)
        except k.KnowledgeError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        await audit.record(db, tool="knowledge.get", decision="read",
                           detail={"document": did, "revision": data["revision"], "view": "graph"})
        data["preview_truncated"] = len(data["markdown"]) > 12000
        data["markdown"] = data["markdown"][:12000]
    return JSONResponse(data)


@router.post("/ui/knowledge/graph/rebuild")
async def graph_rebuild(request: Request):
    form = await request.form()
    collection = str(form.get("collection", ""))
    try:
        async with session() as db:
            await k.lock_writes(db)
            result = await knowledge_graph.rebuild(db, collection or None)
            await audit.record(db, tool="knowledge.graph.rebuild", decision="indexed",
                               detail={"collection": collection or "all", **result})
    except k.KnowledgeError as exc:
        return redirect("/ui/knowledge/graph", str(exc))
    return redirect(collection_url(collection, "settings") if collection else "/ui/knowledge/graph",
                    f"Indexed {result['links']} links from {result['documents']} published documents.")


# Raw HTML is displayed as text. Images are deliberately text-only: reading a note
# must not cause requests to an arbitrary server. The parser rejects unsafe URL schemes.
_markdown = MarkdownIt("commonmark", {"html": False, "linkify": False}).enable(["table", "strikethrough"]).disable("image")
_KIND_LABELS = {"documentation": "Documentation", "decision": "Decision", "memory": "Memory",
                "operational": "Temporary note"}
_CAPABILITIES = {"read-only": ("Read documents", ("knowledge_search", "knowledge_get", "knowledge_list", "knowledge_neighbors")),
                 "contribute": ("Propose changes", ("knowledge_propose",))}


def readable(body, source_path="", paths=None):
    tokens = _markdown.parse(body)
    used = {}
    for index, token in enumerate(tokens):
        if token.type == "heading_open":
            slug = re.sub(r"[^\w-]+", "-", tokens[index + 1].content.lower()).strip("-") or "section"
            count = used.get(slug, 0)
            used[slug] = count + 1
            token.attrSet("id", "note-" + slug + ("-" + str(count) if count else ""))
        for child in token.children or []:
            if child.type != "link_open":
                continue
            href = child.attrGet("href") or ""
            if href.startswith("#"):
                child.attrSet("href", "#note-" + unquote(href[1:]))
            elif paths:
                target = knowledge_graph.target_path(source_path, href, "markdown")
                if target in paths:
                    fragment = urlsplit(href).fragment
                    child.attrSet("href", "/ui/knowledge/documents/" + paths[target] +
                                  ("#note-" + unquote(fragment) if fragment else ""))
    return Markup(_markdown.renderer.render(tokens, _markdown.options, {}))


async def published_paths(db, rid):
    return dict((await db.execute(select(k.Document.path, k.Document.id).join(
        k.Revision, k.Document.current_revision == k.Revision.id).where(*k.visible(rid)))).all())


def collection_url(rid, tab="documents", **params):
    return "/ui/knowledge?" + urlencode({"collection": rid, "tab": tab, **params})


def git_available():
    root = k.env("KNOWLEDGE_GIT_ROOT", "")
    return bool(root and Path(root).is_dir())


def draft_values(form=None, doc=None, mode="write"):
    doc = doc or {}
    values = {"title": doc.get("title", ""), "body": doc.get("markdown", ""),
              "path": doc.get("path", ""), "kind": doc.get("kind", "documentation"),
              "source": doc.get("source", ""), "expected_revision": doc.get("revision", ""),
              "expires_at": (doc.get("expires_at") or (now() + timedelta(days=30)).isoformat()),
              "mode": mode, "git_commit": "", "preview_path": ""}
    if form is not None:
        values.update({key: str(form.get(key, "")) for key in values})
        values["mode"] = "import" if form.get("mode") == "import" or form.get("import_git") == "1" else "write"
        values["kind"] = str(form.get("kind", "documentation"))
    return values


def expiry_input(value):
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(UTC).replace(tzinfo=None)
        return parsed.isoformat(timespec="seconds")
    except ValueError:
        return value


async def editor(request, rid, values, *, error=None, preview=None, current=None, status=200):
    async with session() as db:
        try:
            res = await k.collection(db, rid)
            paths = await published_paths(db, rid)
        except k.KnowledgeError:
            return redirect("/ui/knowledge", "Collection not found.")
    response = render(request, "knowledge_editor.html", collection=res, draft=values, draft_error=error,
                      kinds=_KIND_LABELS, expiry_value=expiry_input(values["expires_at"]),
                      import_available=git_available(), preview=preview,
                      preview_html=readable(preview["body"], values["path"], paths) if preview else None,
                      current=current, current_html=readable(current["markdown"], current["path"], paths) if current else None)
    response.status_code = status
    return response


async def sharing_context(db, res, aid):
    agents = list(await db.scalars(select(Agent).order_by(Agent.name)))
    agent = next((a for a in agents if a.id == aid), None)
    # Only an explicit empty string means every agent. Never fall back to it for a stale selection.
    if aid != "" and agent is None:
        return {"agents": agents, "audience": None}
    policies = list(await db.scalars(select(Policy)))
    mine = [p for p in policies if p.agent_id in (None, aid or None)]
    groups = []
    for key, (label, tools) in _CAPABILITIES.items():
        paths = [f"mcp/{res.name}/tools/{tool}" for tool in tools]
        states = {tool_access.state_of(mine, path, aid or None) for path in paths}
        groups.append({"key": key, "label": label, "state": next(iter(states)) if len(states) == 1 else "mixed"})
    # This intentionally describes standing access, without consuming or promising a
    # session/operation-bound temporary grant. Access uses the same conservative helper.
    outcomes = []
    subjects = [agent] if agent else agents
    if not agent:
        subjects = [SimpleNamespace(id=None, name="Every new agent", disabled=False), *subjects]
    for subject in subjects:
        applicable = [p for p in policies if p.agent_id in (None, subject.id)]
        row = {"agent": subject, "capabilities": []}
        for key, (_, tools) in _CAPABILITIES.items():
            rows = [tool_access.Row(name=tool, group=key, pattern=f"mcp/{res.name}/tools/{tool}") for tool in tools]
            tool_access.standing_outcomes(rows, res, applicable, subject)
            statuses = [item.outcome for item in rows]
            row["capabilities"].append(statuses[0] if len(set(statuses)) == 1 else "Mixed access")
        outcomes.append(row)
    return {"agents": agents, "audience": aid, "audience_agent": agent, "sharing_groups": groups, "outcomes": outcomes,
            "sharing_snapshot": tool_access.policy_snapshot(res, policies, agent, scope="knowledge-sharing")}


@router.get("/ui/knowledge")
async def home(request: Request, collection: str = "", q: str = "", offset: int = 0,
               tab: str = "documents", agent: str = "", browse: bool = False):
    return await library(request, collection, q, offset, tab, agent, browse)


async def library(request, collection="", q="", offset=0, tab="documents", agent="", browse=False,
                  error=None, collection_draft=None, sharing_draft=None, sharing_conflict=False):
    tab = tab if tab in ("documents", "review", "sharing", "settings") else "documents"
    async with session() as db:
        collections = list(await db.scalars(select(Resource).where(Resource.kind == "mcp").order_by(Resource.name)))
        collections = [r for r in collections if r.config.get("adapter") == "knowledge"]
        choice = collection or (request.cookies.get("kw_knowledge_collection", "") if not browse else "")
        selected = next((r for r in collections if r.id == choice), None)
        if collection and not selected:
            error = "Collection not found. Choose an available collection."
        if not selected and not browse and not collection and len(collections) == 1:
            selected = collections[0]
        documents, proposals, results, review_count, sharing = {"documents": [], "next_offset": None}, [], None, 0, {}
        if selected:
            review_count = await db.scalar(select(func.count()).select_from(k.Revision).join(k.Document)
                .where(k.Document.resource_id == selected.id, k.Revision.status == "pending"))
            if tab == "documents":
                documents = await k.list_documents(db, selected.id, max(0, offset), 50)
                if q.strip():
                    try:
                        results = await k.search(db, selected.id, q)
                    except k.KnowledgeError as exc:
                        results = {"results": [], "mode": "text", "warning": str(exc)}
                    await audit.record(db, tool="knowledge.search", decision="read", detail={"collection": selected.id})
            elif tab == "review":
                proposals = (await db.execute(select(k.Revision, k.Document, Agent.name).join(k.Document)
                    .outerjoin(Agent, Agent.id == k.Revision.proposed_by)
                    .where(k.Document.resource_id == selected.id, k.Revision.status == "pending")
                    .order_by(k.Revision.created_at).offset(max(0, offset)).limit(50))).all()
            elif tab == "sharing":
                sharing = await sharing_context(db, selected, agent)
                if sharing["audience"] is None:
                    error = error or "Agent not found. Choose an audience again."
                elif sharing_draft is not None:
                    for group in sharing["sharing_groups"]:
                        group["saved_state"] = group["state"]
                        state = str(sharing_draft.get(group["key"], "mixed"))
                        if state in (*tool_access.STATES, "mixed"):
                            group["state"] = state
        elif q:
            error = "Choose a collection to search its documents."
        recent = {}
        if not selected:
            rows = (await db.execute(select(k.Document, k.Revision).join(k.Revision, k.Document.current_revision == k.Revision.id)
                .where(k.Revision.status == "published", (k.Revision.expires_at.is_(None)) | (k.Revision.expires_at > now()))
                .order_by(k.Revision.reviewed_at.desc()).limit(100))).all()
            for doc, revision in rows:
                entries = recent.setdefault(doc.resource_id, [])
                if len(entries) < 3:
                    entries.append({"id": doc.id, "title": revision.title})
    response = render(request, "knowledge.html", collections=collections, selected=selected, documents=documents,
                      proposals=proposals, review_count=review_count, results=results, q=q, tab=tab,
                      offset=max(0, offset), kinds=_KIND_LABELS, recent=recent, error=error, collection_draft=collection_draft or {},
                      import_available=git_available(), semantic=knowledge_index.backend() is not None,
                      sharing_conflict=sharing_conflict, **sharing)
    if selected:
        response.set_cookie("kw_knowledge_collection", selected.id, max_age=31536000, httponly=True, samesite="lax")
    return response


@router.post("/ui/knowledge/collections")
async def create(request: Request):
    form = await request.form()
    try:
        async with session() as db:
            await k.lock_writes(db)
            res = await k.create_collection(db, str(form.get("name", "")).strip(), str(form.get("description", "")))
            await audit.record(db, tool="knowledge.collection.create", decision="saved", detail={"collection": res.id})
            rid = res.id
    except (k.KnowledgeError, IntegrityError) as exc:
        return await library(request, browse=True, collection_draft=dict(form),
                             error=str(exc) if isinstance(exc, k.KnowledgeError) else "Collection already exists.")
    return redirect(collection_url(rid), "Collection created. Agent access is blocked by default, but standing allow rules "
                                         "may already grant access. Review Sharing before publishing.")


@router.get("/ui/knowledge/{rid}/new")
async def new_document(request: Request, rid: str, mode: str = "write"):
    return await editor(request, rid, draft_values(mode="import" if mode == "import" else "write"))


@router.get("/ui/knowledge/documents/{did}/edit")
async def edit_document(request: Request, did: str, mode: str = "write"):
    async with session() as db:
        doc = await db.get(k.Document, did)
        if not doc:
            return redirect("/ui/knowledge", "Document not found.")
        try:
            data = await k.get_document(db, doc.resource_id, did)
        except k.KnowledgeError as exc:
            return redirect(collection_url(doc.resource_id), str(exc))
    return await editor(request, doc.resource_id, draft_values(doc=data, mode="import" if mode == "import" else "write"))


@router.post("/ui/knowledge/{rid}/publish")
async def publish(request: Request, rid: str):
    form = await request.form()
    values = draft_values(form)
    preview = None
    try:
        body, version = values["body"], ""
        path = values["path"].strip()
        if not path and values["mode"] == "write":
            path = re.sub(r"[^a-z0-9]+", "-", values["title"].lower()).strip("-")[:180] or "document"
            path += ".md"
        values["path"] = path
        source = values["source"]
        if values["mode"] == "import":
            body, version = await k.git_markdown(path)
            source = "git:" + path
            preview = {"body": body, "commit": version}
            if form.get("action") != "publish":
                values["git_commit"] = version
                values["preview_path"] = path
                return await editor(request, rid, values, preview=preview)
            if not values["git_commit"] or values["git_commit"] != version or values["preview_path"] != path:
                values["git_commit"] = version
                values["preview_path"] = path
                return await editor(request, rid, values, preview=preview,
                    error="The source file or commit changed or has not been previewed. Review this version before publishing.", status=409)
        if not body.strip() or len(body.encode("utf-8")) > k.MAX_BYTES or "\x00" in body:
            raise k.KnowledgeError("Content must contain text and fit within 256 KB.")
        if values["mode"] == "write" and form.get("action") == "preview":
            return await editor(request, rid, values, preview={"body": body, "commit": ""})
        expires_at = None
        if values["kind"] == "operational" and values["expires_at"]:
            expires_at = datetime.fromisoformat(values["expires_at"])
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            if not now() < expires_at <= now() + timedelta(days=365):
                raise k.KnowledgeError("Choose an expiry in the next 365 days (UTC).")
        async with session() as db:
            await k.lock_writes(db)
            rev = await k.propose(db, rid, path=path, title=values["title"], body=body,
                kind=values["kind"], source=source, source_version=version,
                expected_revision=values["expected_revision"] or None,
                retention_days=int(form.get("retention_days", "30")))
            if values["kind"] == "operational" and values["expected_revision"]:
                base = await db.get(k.Revision, values["expected_revision"])
                if expires_at is None and base and base.kind == "operational":
                    expires_at = base.expires_at
            if expires_at is not None:
                if values["expected_revision"]:
                    base = await db.get(k.Revision, values["expected_revision"])
                    # The browser displays seconds; do not shorten an unchanged expiry
                    # by dropping the stored fractional seconds. propose() has already
                    # validated this base revision belongs to this document.
                    if base and base.expires_at and base.expires_at.replace(microsecond=0) == expires_at:
                        expires_at = base.expires_at
                rev.expires_at = expires_at
            await k.review(db, rev.id, True)
            did = rev.document_id
            await audit.record(db, tool="knowledge.publish", decision="published",
                detail={"collection": rid, "revision": rev.id, "sha256": rev.sha256, "source_version": version})
    except (k.KnowledgeError, ValueError, IntegrityError) as exc:
        current = None
        async with session() as db:
            doc = await db.scalar(select(k.Document).where(k.Document.resource_id == rid, k.Document.path == values["path"]))
            if doc and doc.current_revision and doc.current_revision != values["expected_revision"]:
                try:
                    current = await k.get_document(db, rid, doc.id)
                except k.KnowledgeError:
                    pass
        message = str(exc) if isinstance(exc, k.KnowledgeError) else "Check the expiry and document details, then try again."
        return await editor(request, rid, values, error=message, preview=preview, current=current,
                            status=409 if current else 422)
    return redirect("/ui/knowledge/documents/" + did, "Published.")


@router.post("/ui/knowledge/{rid}/sharing")
async def sharing_save(request: Request, rid: str):
    form = await request.form()
    aid = form.get("agent")
    single_audience = isinstance(aid, str) and len(form.getlist("agent")) == 1
    if single_audience and form.get("action") == "show":
        return redirect(collection_url(rid, "sharing", agent=aid))
    # A changed selector is not a concurrent edit: never offer to replay another audience's draft.
    if not single_audience or form.getlist("shown_agent") != [aid]:
        response = await library(request, rid, tab="sharing", agent=None,
                                 error="Nothing was saved. Choose an audience and click Show permissions first.")
        response.status_code = 409
        return response
    stale = False
    try:
        async with session() as db:
            await tool_access.lock_policy_writes(db)
            res = await k.collection(db, rid)
            agent = await db.get(Agent, aid) if aid else None
            if aid and not agent:
                raise k.KnowledgeError("Agent not found. Sharing was not changed.")
            policies = list(await db.scalars(select(Policy)))
            if str(form.get("sharing_snapshot", "")) != tool_access.policy_snapshot(res, policies, agent, scope="knowledge-sharing"):
                stale = True
                raise k.KnowledgeError("Sharing changed since this page opened. Nothing was saved. Review your choices alongside the current saved settings.")
            policies = [p for p in policies if p.agent_id == (aid or None)]
            rows, wanted = [], {}
            for key, (_, tools) in _CAPABILITIES.items():
                state = str(form.get(key, "mixed"))
                if state not in (*tool_access.STATES, "mixed"):
                    raise k.KnowledgeError("Choose a valid sharing setting.")
                for tool in tools:
                    path = f"mcp/{res.name}/tools/{tool}"
                    rows.append(tool_access.Row(name=tool, group=key, pattern=path,
                        state=tool_access.state_of(policies, path, aid or None)))
                    if state != "mixed":
                        wanted[tool] = state
            change = tool_access.plan(rows, wanted, policies, aid or None)
            for rule in change.delete:
                await db.delete(rule)
            for path, effect in change.add:
                db.add(Policy(agent_id=aid or None, pattern=path, effect=effect, created_by="ui", note="knowledge sharing"))
            await audit.record(db, tool="knowledge.sharing", decision="saved",
                detail={"collection": rid, "agent": aid or "every agent", "added": len(change.add), "removed": len(change.delete)})
    except k.KnowledgeError as exc:
        response = await library(request, rid, tab="sharing", agent=aid, error=str(exc),
                                 sharing_draft=form, sharing_conflict=stale)
        response.status_code = 409 if stale else 422
        return response
    return redirect(collection_url(rid, "sharing", agent=aid), "Sharing saved. Standing access is shown below.")


@router.get("/ui/knowledge/documents/{did}")
async def document(request: Request, did: str, download: bool = False):
    async with session() as db:
        doc = await db.get(k.Document, did)
        if not doc:
            return redirect("/ui/knowledge", "Document not found.")
        try:
            res = await k.collection(db, doc.resource_id)
            data = await k.get_document(db, res.id, did)
            paths = await published_paths(db, res.id)
        except k.KnowledgeError as exc:
            return redirect("/ui/knowledge", str(exc))
        author_id = data["attribution"].removeprefix("agent:")
        author = await db.get(Agent, author_id) if data["attribution"].startswith("agent:") else None
        contributor = author.name if author else data["attribution"]
        await audit.record(db, tool="knowledge.get", decision="read", detail={"document": did, "revision": data["revision"]})
    if download:
        return PlainTextResponse(data["markdown"], media_type="text/markdown",
                                 headers={"Content-Disposition": 'attachment; filename="knowledge.md"'})
    return render(request, "knowledge_document.html", doc=data, collection=res, contributor=contributor, kinds=_KIND_LABELS, rendered=readable(data["markdown"], data["path"], paths))


@router.get("/ui/knowledge/proposals/{revision_id}")
async def proposal(request: Request, revision_id: str, next: str = ""):
    async with session() as db:
        rev = await db.get(k.Revision, revision_id)
        if not rev:
            return redirect("/ui/knowledge", "Proposal not found.")
        doc = await db.get(k.Document, rev.document_id)
        try:
            res = await k.collection(db, doc.resource_id)
            body = k.markdown(rev)
            old = await db.get(k.Revision, doc.current_revision) if doc.current_revision else None
            previous = k.markdown(old) if old else ""
            paths = await published_paths(db, res.id)
        except k.KnowledgeError as exc:
            return redirect("/ui/knowledge", str(exc))
        author = await db.get(Agent, rev.proposed_by) if rev.proposed_by else None
        contributor = author.name if author else rev.attribution
        diff = "".join(difflib.unified_diff(previous.splitlines(True), body.splitlines(True),
                                          fromfile="Current published Markdown", tofile="Proposed Markdown"))
    return render(request, "knowledge_proposal.html", revision=rev, doc=doc, collection=res, body=body, diff=diff, contributor=contributor,
                  next="/ui" if next == "/ui" else "", rendered=readable(body, doc.path, paths), kinds=_KIND_LABELS)


@router.post("/ui/knowledge/proposals/{revision_id}")
async def review(request: Request, revision_id: str):
    form = await request.form()
    try:
        if form.get("action") not in ("approve", "reject"):
            raise k.KnowledgeError("Choose approve or reject.")
        async with session() as db:
            await k.lock_writes(db)
            rev = await k.review(db, revision_id, form["action"] == "approve")
            doc = await db.get(k.Document, rev.document_id)
            rid = doc.resource_id
            await audit.record(db, tool="knowledge.review", decision=rev.status,
                               detail={"revision": rev.id, "collection": rid, "sha256": rev.sha256})
    except k.KnowledgeError as exc:
        return redirect("/ui/knowledge/proposals/" + revision_id +
                        ("?next=/ui" if form.get("next") == "/ui" else ""), str(exc))
    events.publish("knowledge.reviewed", id=rev.id, status=rev.status)
    return redirect("/ui" if form.get("next") == "/ui" else collection_url(rid, "review"),
                    "Proposal " + rev.status + ".")


@router.post("/ui/knowledge/{rid}/archive")
async def archive(request: Request, rid: str):
    form = await request.form()
    try:
        async with session() as db:
            await k.lock_writes(db)
            await k.archive(db, rid, str(form.get("document_id", "")), str(form.get("expected_revision", "")))
            await audit.record(db, tool="knowledge.archive", decision="archived",
                               detail={"collection": rid, "document": str(form.get("document_id", ""))})
    except k.KnowledgeError as exc:
        return redirect(collection_url(rid), str(exc))
    return redirect(collection_url(rid), "Archived. This document is no longer returned to agents.")


@router.post("/ui/knowledge/{rid}/reindex")
async def reindex(rid: str):
    try:
        async with session() as db:
            count = await k.reindex(db, rid)
            res = await k.collection(db, rid)
            res.config = {**res.config, "knowledge_indexed_at": now().isoformat(), "knowledge_indexed_chunks": count}
            await audit.record(db, tool="knowledge.reindex", decision="indexed", detail={"collection": rid, "chunks": count})
    except (k.KnowledgeError, knowledge_index.IndexUnavailable) as exc:
        return redirect(collection_url(rid, "settings"), str(exc))
    return redirect(collection_url(rid, "settings"), f"Indexed {count} chunks for hybrid retrieval.")


@router.post("/ui/knowledge/{rid}/rechunk")
async def rechunk(rid: str):
    try:
        async with session() as db:
            await k.lock_writes(db)
            result = await k.rechunk(db, rid)
            await audit.record(db, tool="knowledge.rechunk", decision="rechunked", detail={"collection": rid, **result})
    except k.KnowledgeError as exc:
        return redirect(collection_url(rid, "settings"), str(exc))
    message = (f"Updated search passages for {result['changed_documents']} documents. "
               "Published content and review history are unchanged.")
    if result["changed_documents"] and knowledge_index.backend() is not None:
        message += " Rebuild the semantic index to include the new passages."
    return redirect(collection_url(rid, "settings"), message)
