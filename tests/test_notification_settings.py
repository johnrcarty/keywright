"""Testing a notification draft must never activate it or discard its inputs."""
from html.parser import HTMLParser
from typing import ClassVar
from unittest.mock import AsyncMock

import httpx
import pytest

from keywright_server.notify.base import Field, Notifier, ProbeResult, registry
from keywright_server.notify.manager import manager
from keywright_server.settings_store import get, put
from keywright_server.web.app import create_app


class DraftNotifier(Notifier):
    id = 'draft-test'
    label = 'Example provider'
    description = 'A synthetic notification provider.'
    probe_checks_connection = True
    fields: ClassVar = [Field('url', 'Server URL', 'url', required=True),
              Field('token', 'Access token', 'password', required=True),
              Field('targets', 'Destinations', 'multiselect', options_from_probe='targets')]
    result = ProbeResult(ok=True, message='Connected.', choices={'targets': [('phone', 'Example phone')]})
    seen: ClassVar = []

    async def probe(self):
        self.seen.append(self.config)
        return self.result

    async def send(self, *args):
        pass


class DraftForm(HTMLParser):
    """Read the actual returned draft, skipping disabled providers and unchecked targets."""

    def __init__(self, html):
        super().__init__()
        self.data = {}
        self.active = False
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self.active = False
        elif tag == 'option' and 'data-check-label' in attrs and 'selected' in attrs:
            self.data['driver'] = attrs['value']
        elif tag == 'fieldset' and 'data-provider' in attrs:
            self.active = 'disabled' not in attrs
        elif self.active and tag == 'input' and (attrs['type'] != 'checkbox' or 'checked' in attrs):
            self.data[attrs['name']] = attrs.get('value', 'on')


@pytest.fixture
async def settings_http(db, monkeypatch):
    from keywright_server.web import auth
    await auth.set_password(db, "adminpass123")
    monkeypatch.setitem(registry, DraftNotifier.id, DraftNotifier)
    monkeypatch.setattr(manager, 'reload', AsyncMock())
    monkeypatch.setattr(DraftNotifier, 'seen', [])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()),
                                base_url='http://settings.test', headers={'Origin': 'http://settings.test'}) as http:
        await http.post('/ui/login', data={'password': 'adminpass123'})
        yield http


@pytest.mark.parametrize('ok', [True, False])
async def test_probe_is_a_draft_even_when_it_succeeds(db, settings_http, monkeypatch, ok):
    saved = {'driver': 'log', 'config': {}, 'buttons': ['deny']}
    await put(db, 'notifications', saved)
    monkeypatch.setattr(DraftNotifier, 'result', ProbeResult(ok=ok, message='Example result',
                                                          choices={'targets': [('phone', 'Example phone')]}))
    page = await settings_http.post('/ui/settings/notifications/probe', data={
        'driver': 'draft-test', 'url': 'https://notify.example.invalid', 'token': 'synthetic-draft-token'})
    assert page.status_code == 200
    assert await get(db, 'notifications') == saved
    manager.reload.assert_not_awaited()
    assert 'synthetic-draft-token' in page.text
    assert 'https://notify.example.invalid' in page.text
    assert ('Connection successful' if ok else 'Connection failed') in page.text
    assert 'synthetic-draft-token' not in page.headers.get('set-cookie', '')
    if ok:
        assert 'Example phone' in page.text


@pytest.mark.parametrize('ok', [True, False])
@pytest.mark.parametrize('new_driver', ['draft-test', 'log'])
async def test_probe_keeps_saved_password_masked_across_concurrent_save(
        db, settings_http, monkeypatch, ok, new_driver):
    old_config = {'url': 'https://draft.example.invalid', 'token': 'synthetic-old-token'}
    await put(db, 'notifications', {'driver': 'draft-test', 'config': old_config})
    new_config = {'url': 'https://new.example.invalid', 'token': 'synthetic-new-token'}
    replacement = {'driver': new_driver, 'config': new_config if new_driver == 'draft-test' else {}}
    monkeypatch.setattr(DraftNotifier, 'fields', [*DraftNotifier.fields, Field('extra', 'Extra', 'password')])

    async def probe(self):
        assert self.config['token'] == 'synthetic-old-token'
        assert self.config['extra'] == 'synthetic-draft-value'
        # A separate session saves new settings while this provider is testing the old ones.
        await put(db, 'notifications', replacement)
        return ProbeResult(ok=ok, message='Example result')

    with monkeypatch.context() as first:
        first.setattr(DraftNotifier, 'probe', probe)
        page = await settings_http.post('/ui/settings/notifications/probe', data={
            'driver': 'draft-test', 'url': 'https://draft.example.invalid', 'token': '***',
            'extra': 'synthetic-draft-value'})
    assert page.status_code == 200
    assert ('Connection successful' if ok else 'Connection failed') in page.text
    assert 'synthetic-old-token' not in page.text and 'synthetic-new-token' not in page.text
    assert 'name="token" value="***"' in page.text
    assert 'name="extra" value="synthetic-draft-value"' in page.text
    assert 'https://draft.example.invalid' in page.text
    assert 'synthetic-' not in str(page.headers)
    assert await get(db, 'notifications') == replacement
    assert isinstance(manager.reload, AsyncMock)
    manager.reload.assert_not_awaited()

    form = DraftForm(page.text).data
    assert form['driver'] == 'draft-test' and form['url'] == old_config['url'] and form['token'] == '***'
    for suffix in ('/probe', '', '/draft'):
        rejected = await settings_http.post('/ui/settings/notifications' + suffix, data=form)
        assert not DraftNotifier.seen
        manager.reload.assert_not_awaited()
        assert await get(db, 'notifications') == replacement
        assert rejected.status_code == 200 and 'Re-enter' in rejected.text
        assert 'synthetic-old-token' not in rejected.text and 'synthetic-new-token' not in rejected.text
        assert 'synthetic-' not in str(rejected.headers)
        returned = DraftForm(rejected.text).data
        for key in ('driver', 'url', 'token', 'extra'):
            assert returned[key] == form[key]


@pytest.mark.parametrize('driver,url_field,secret_field', [
    ('homeassistant', 'base_url', 'token'), ('webhook', 'url', 'auth_header')])
async def test_changing_notification_url_requires_reentry(db, settings_http, monkeypatch,
                                                         driver, url_field, secret_field):
    original = 'https://notify.example.invalid/first'
    changed = 'https://notify.example.invalid/second'
    saved = {'driver': driver, 'config': {url_field: original, secret_field: 'synthetic-saved'}}
    await put(db, 'notifications', saved)
    seen = []

    async def probe(self):
        seen.append((self.config[url_field], self.config[secret_field]))
        return ProbeResult(ok=True)

    monkeypatch.setattr(registry[driver], 'probe', probe)
    assert isinstance(manager.reload, AsyncMock)
    path = '/ui/settings/notifications'
    form = {'driver': driver, url_field: changed, secret_field: '***'}
    for suffix in ('', '/draft', '/probe'):
        page = await settings_http.post(path + suffix, data=form)
        manager.reload.assert_not_awaited()
        assert not seen and await get(db, 'notifications') == saved
        assert page.status_code == 200 and 'Re-enter' in page.text
        assert changed in page.text and f'name="{secret_field}" value="***"' in page.text
        assert 'synthetic-saved' not in page.text and 'synthetic-' not in str(page.headers)

    unchanged = await settings_http.post(path + '/probe', data={**form, url_field: f' {original} '})
    assert seen == [(original, 'synthetic-saved')]
    assert 'synthetic-saved' not in unchanged.text
    form[secret_field] = 'synthetic-entered'
    tested = await settings_http.post(path + '/probe', data=form)
    assert seen[-1] == (changed, 'synthetic-entered')
    assert 'synthetic-entered' in tested.text and 'synthetic-saved' not in tested.text
    assert await get(db, 'notifications') == saved
    manager.reload.assert_not_awaited()
    assert (await settings_http.post(path, data=form)).status_code == 303
    config = (await get(db, 'notifications'))['config']
    assert (config[url_field], config[secret_field]) == (changed, 'synthetic-entered')
    manager.reload.assert_awaited_once()


async def test_mask_needs_a_valid_saved_destination_and_credential(db, settings_http, monkeypatch):
    url = 'https://notify.example.invalid/hook'
    header = {'auth_header': 'synthetic-header'}
    probe = AsyncMock(return_value=ProbeResult(ok=True))
    monkeypatch.setattr(registry['webhook'], 'probe', probe)
    assert isinstance(manager.reload, AsyncMock)
    for config in [header, {**header, 'url': ''}, {'url': url},
                   {**header, 'url': 'https://'}, {**header, 'url': 'https://notify.example.invalid:bad'}]:
        saved = {'driver': 'webhook', 'config': config}
        await put(db, 'notifications', saved)
        form = {'driver': 'webhook', 'url': config.get('url') or url, 'auth_header': '***'}
        for suffix in ('/draft', '/probe', ''):
            page = await settings_http.post('/ui/settings/notifications' + suffix, data=form)
            assert page.status_code == 200 and 'Re-enter' in page.text
            assert 'synthetic-header' not in page.text and 'name="auth_header" value="***"' in page.text
            probe.assert_not_awaited()
            manager.reload.assert_not_awaited()
            assert await get(db, 'notifications') == saved


async def test_choose_provider_and_invalid_save_leave_active_settings_alone(db, settings_http):
    saved = {'driver': 'log', 'config': {}, 'buttons': ['deny']}
    await put(db, 'notifications', saved)
    draft = await settings_http.post('/ui/settings/notifications/draft', data={'driver': 'draft-test'})
    assert draft.status_code == 200 and 'Unsaved notification settings' in draft.text
    assert not DraftNotifier.seen
    invalid = await settings_http.post('/ui/settings/notifications', data={'driver': 'draft-test',
                                                                       'url': 'https://example.invalid'})
    assert 'Complete the required fields' in invalid.text
    assert await get(db, 'notifications') == saved
    manager.reload.assert_not_awaited()
    unknown = await settings_http.post('/ui/settings/notifications', data={'driver': 'unknown-provider'})
    assert unknown.status_code == 200 and 'Choose a notification provider' in unknown.text
    assert await get(db, 'notifications') == saved


async def test_explicit_save_preserves_masked_secret_and_discovered_destinations(db, settings_http):
    config = {'url': 'https://notify.example.invalid', 'token': 'synthetic-saved-token'}
    await put(db, 'notifications', {'driver': 'draft-test', 'config': config})
    page = await settings_http.get('/ui/settings')
    assert 'synthetic-saved-token' not in page.text and 'value="***"' in page.text
    for suffix, message in [('/draft', 'Unsaved notification settings'), ('', 'Complete the required fields')]:
        page = await settings_http.post('/ui/settings/notifications' + suffix, data={
            'driver': 'draft-test', 'token': '***'})  # Missing required URL.
        assert message in page.text
        assert 'synthetic-saved-token' not in page.text and 'name="token" value="***"' in page.text
    saved = await settings_http.post('/ui/settings/notifications', data={
        'driver': 'draft-test', 'url': 'https://notify.example.invalid', 'token': '***', 'targets': 'phone',
        'choices': '{"targets": [["phone", "Example phone"]]}'})
    assert saved.status_code == 303
    cfg = await get(db, 'notifications')
    assert set(cfg) == {'driver', 'config', 'buttons', 'choices'}
    assert cfg['config'] == {'url': 'https://notify.example.invalid', 'token': 'synthetic-saved-token',
                             'targets': ['phone']}
    assert cfg['choices'] == {'targets': [['phone', 'Example phone']]}
    manager.reload.assert_awaited_once()
    page = await settings_http.get('/ui/settings')
    assert 'Example phone' in page.text and 'synthetic-saved-token' not in page.text


async def test_notification_mutations_require_same_origin(settings_http):
    response = await settings_http.post('/ui/settings/notifications', data={'driver': 'log'},
                                        headers={'Origin': 'https://elsewhere.example'})
    assert response.status_code == 403
    manager.reload.assert_not_awaited()


async def test_webhook_validation_does_not_claim_a_connection_or_save(db, settings_http):
    await put(db, 'notifications', {'driver': 'log', 'config': {}})
    page = await settings_http.post('/ui/settings/notifications/probe', data={
        'driver': 'webhook', 'url': 'https://unreachable.example.invalid', 'format': 'json'})
    assert page.status_code == 200
    assert 'Settings valid.' in page.text and 'Delivery has not been tested.' in page.text
    assert 'Connection successful' not in page.text and 'Saved.' not in page.text
    assert (await get(db, 'notifications'))['driver'] == 'log'
    manager.reload.assert_not_awaited()
