"""Ежедневная очистка одноразовых архивов и успешных старых запусков обслуживания."""
import base64
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.request

PRODUCERS = {
    "test": (7, ".github/workflows/temporary-tests.yml"),
    "diagnostics": (14, ".github/workflows/temporary-diagnostics.yml"),
}
PROTECTED = set()

def need(condition, message):
    if not condition:
        raise RuntimeError(message)

def valid_id(value):
    return type(value) is int and value > 0

def eligible(a, run, repo_id, protected, now):
    if not valid_id(a.get("id")) or a.get("expired") is not False:
        return False
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", a.get("digest") or ""):
        return False
    match = re.fullmatch(r"temporary-(test|diagnostics)-([1-9][0-9]*)-([1-9][0-9]*)", a.get("name") or "")
    if not match:
        return False
    kind, rid, attempt = match.groups()
    rid, attempt = int(rid), int(attempt)
    days, path = PRODUCERS[kind]
    wr = a.get("workflow_run") or {}
    sha = wr.get("head_sha")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha):
        return False
    if not (rid not in protected and wr.get("id") == rid
            and wr.get("repository_id") == repo_id and wr.get("head_repository_id") == repo_id
            and wr.get("head_branch") == "main" and run.get("id") == rid
            and run.get("run_attempt") == attempt
            and (run.get("repository") or {}).get("id") == repo_id
            and (run.get("head_repository") or {}).get("id") == repo_id
            and run.get("head_branch") == "main" and run.get("head_sha") == sha
            and run.get("path") == path and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and run.get("event") in {"push", "schedule", "workflow_dispatch"}):
        return False
    try:
        created = dt.datetime.fromisoformat(a["created_at"].replace("Z", "+00:00"))
        return created.tzinfo is not None and now - created >= dt.timedelta(days=days)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def api_factory(repo, token):
    opener = urllib.request.build_opener(NoRedirect())
    def api(path, method="GET", missing=False):
        need(re.fullmatch(r"/[A-Za-z0-9_./?=&-]*|", path) is not None and ".." not in path, "Неожиданный путь API")
        req = urllib.request.Request("https://api.github.com/repos/" + repo + path,
            headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"}, method=method)
        try:
            with opener.open(req, timeout=30) as resp:
                if method == "DELETE":
                    need(resp.status == 204, "Удаление не подтверждено")
                    return True
                need(resp.status == 200, "Неожиданный статус API")
                return json.load(resp)
        except urllib.error.HTTPError as error:
            if missing and error.code == 404:
                return None
            raise RuntimeError("API HTTP " + str(error.code)) from None
    return api

def list_artifacts(api):
    result, total, ids = [], None, set()
    for page in range(1, 102):
        data = api(f"/actions/artifacts?per_page=100&page={page}")
        batch, count = data["artifacts"], data["total_count"]
        need(type(count) is int and count >= 0 and isinstance(batch, list) and len(batch) <= 100,
             "Неполный список архивов")
        need(total is None or total == count, "Изменился счётчик архивов")
        total = count
        for a in batch:
            aid = a.get("id")
            need(valid_id(aid) and aid not in ids, "Неоднозначный ID архива")
            ids.add(aid)
            result.append(a)
        if len(result) == total:
            return result
        need(bool(batch) and len(result) < total, "Неполная пагинация")
    raise RuntimeError("Превышен предел страниц")

def protected_runs(api, repo):
    protected = set(PROTECTED)
    if repo == "Herurg123/pii-shield-releases":
        value = api("/contents/release/windows/plan.json?ref=main")
        need(value.get("encoding") == "base64", "Неизвестный формат плана")
        evidence = json.loads(base64.b64decode(value["content"]))["evidence"]
        need(isinstance(evidence, list) and len(evidence) >= 3, "Неполный план доказательств")
        for entry in evidence:
            need(valid_id(entry.get("run")), "Неизвестный ID доказательства")
            protected.add(entry["run"])
    return protected

def clean(api, repo, repo_id, now):
    info = api("")
    need(info.get("id") == repo_id and info.get("full_name") == repo
         and info.get("private") is False and info.get("visibility") == "public"
         and info.get("default_branch") == "main", "Не совпала область обслуживания")
    protected = protected_runs(api, repo)
    artifacts = list_artifacts(api)
    candidates = []
    for a in artifacts:
        rid = (a.get("workflow_run") or {}).get("id")
        if not valid_id(rid) or rid in protected:
            continue
        if not re.fullmatch(r"temporary-(test|diagnostics)-[1-9][0-9]*-[1-9][0-9]*", a.get("name") or ""):
            continue
        run = api(f"/actions/runs/{rid}")
        if eligible(a, run, repo_id, protected, now):
            candidates.append((a, rid))
    need(len(candidates) <= 20, "Слишком много кандидатов, требуется проверка")
    deleted = 0
    for old, rid in candidates:
        aid = old["id"]
        current = api(f"/actions/artifacts/{aid}", missing=True)
        if current is None:
            continue
        if current != old:
            continue
        if not eligible(current, api(f"/actions/runs/{rid}"), repo_id, protected_runs(api, repo), now):
            continue
        api(f"/actions/artifacts/{aid}", "DELETE")
        need(api(f"/actions/artifacts/{aid}", missing=True) is None, "Архив не исчез после удаления")
        deleted += 1
        print("Удалён одноразовый архив ID", aid)
    print(f"MAINTENANCE_PASS: проверено={len(artifacts)} кандидатов={len(candidates)} удалено={deleted}")

def selftest():
    from copy import deepcopy
    now = dt.datetime(2027, 1, 15, tzinfo=dt.timezone.utc)
    h = "a" * 64
    a = {"id": 7, "name": "temporary-test-12-1", "expired": False, "digest": "sha256:" + h,
         "created_at": "2027-01-01T00:00:00Z",
         "workflow_run": {"id":12, "repository_id":5, "head_repository_id":5,
                          "head_branch":"main", "head_sha":h}}
    r = {"id":12, "run_attempt":1, "repository":{"id":5}, "head_repository":{"id":5},
         "head_branch":"main", "head_sha":h, "path":PRODUCERS["test"][1],
         "status":"completed", "conclusion":"success", "event":"push"}
    def check(v):
        need(v, "Сбой синтетической проверки")
    def allowed(aa=a, rr=r, pp=set()):
        return eligible(aa, rr, 5, pp, now)
    check(allowed())
    for changes in ({"name":"release.zip"}, {"name":"temporary-test-13-1"},
                    {"name":"temporary-test-12-2"}, {"digest":None},
                    {"created_at":"2027-01-14T00:00:00Z"}, {"expired":True},
                    {"workflow_run":{**a["workflow_run"], "head_repository_id":9}},
                    {"workflow_run":{**a["workflow_run"], "head_branch":"feature"}},
                    {"workflow_run":{**a["workflow_run"], "head_sha":"b"*64}}):
        check(not allowed({**a, **changes}))
    for changes in ({"path":".github/workflows/windows-release-assembly.yml"}, {"status":"in_progress"},
                    {"conclusion":"failure"}, {"event":"pull_request"}, {"head_repository":{"id":9}}):
        check(not allowed(a, {**r, **changes}))
    check(not allowed(a, r, {12}))
    check(not allowed({**a, "name":"temporary-diagnostics-12-1", "created_at":"2027-01-02T00:00:00Z"},
                      {**r, "path":PRODUCERS["diagnostics"][1]}))
    check(allowed({**a, "name":"temporary-diagnostics-12-1"}, {**r, "path":PRODUCERS["diagnostics"][1]}))
    def mock(path, method="GET", missing=False):
        if path == "":
            return {"id":5, "full_name":"Herurg123/test", "private":False, "visibility":"public", "default_branch":"main"}
        if path.startswith("/actions/artifacts?"):
            return {"total_count":1,"artifacts":[deepcopy(a)]}
        if path == "/actions/runs/12":
            return deepcopy(r)
        if path == "/actions/artifacts/7" and method == "DELETE":
            calls.append(path)
            return True
        if path == "/actions/artifacts/7":
            return None if calls else deepcopy(a)
        raise RuntimeError("Неожиданный тестовый запрос")
    calls = []
    clean(mock, "Herurg123/test", 5, now)
    check(calls == ["/actions/artifacts/7"])
    print("MAINTENANCE_SELFTEST_PASS")


MAINTENANCE_PATH = ".github/workflows/maintenance-inventory.yml"

def old_maintenance(run, repo_id, workflow_id, protected, now, current_id):
    rid = run.get("id")
    if not (valid_id(rid) and rid != current_id and rid not in protected
            and run.get("workflow_id") == workflow_id and run.get("path") == MAINTENANCE_PATH
            and run.get("event") == "schedule" and run.get("head_branch") == "main"
            and run.get("run_attempt") == 1 and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and (run.get("repository") or {}).get("id") == repo_id
            and (run.get("head_repository") or {}).get("id") == repo_id):
        return False
    try:
        updated = dt.datetime.fromisoformat(run["updated_at"].replace("Z", "+00:00"))
        created = dt.datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
        return created.tzinfo is not None and updated.tzinfo is not None and created <= updated and now - updated >= dt.timedelta(days=14)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False

def scheduled_runs(api, workflow_id):
    records, seen, total = [], set(), None
    for page in range(1, 102):
        value = api(f"/actions/workflows/{workflow_id}/runs?event=schedule&status=completed&per_page=100&page={page}")
        count, batch = value["total_count"], value["workflow_runs"]
        need(type(count) is int and count >= 0 and isinstance(batch, list) and len(batch) <= 100,
             "Неполный список запусков обслуживания")
        need(total is None or total == count, "Изменился счётчик запусков")
        total = count
        for item in batch:
            rid = item.get("id")
            need(valid_id(rid) and rid not in seen, "Неоднозначный ID запуска")
            seen.add(rid)
            records.append(item)
        if len(records) == total:
            return records
        need(bool(batch) and len(records) < total, "Неполная пагинация запусков")
    raise RuntimeError("Превышен предел страниц запусков")

def prune_maintenance_runs(api, repo, repo_id, now, current_id):
    info = api("")
    need(info.get("id") == repo_id and info.get("full_name") == repo
         and info.get("private") is False and info.get("visibility") == "public"
         and info.get("default_branch") == "main", "Не совпала область очистки запусков")
    workflow = api("/actions/workflows/maintenance-inventory.yml")
    wid = workflow.get("id")
    need(valid_id(wid) and workflow.get("path") == MAINTENANCE_PATH
         and workflow.get("state") == "active", "Не совпал сценарий обслуживания")
    protected = protected_runs(api, repo)
    records = scheduled_runs(api, wid)
    candidates = [x for x in records if old_maintenance(x, repo_id, wid, protected, now, current_id)]
    need(len(candidates) <= 20, "Слишком много старых запусков; требуется проверка")
    deleted = 0
    for previous in candidates:
        rid = previous["id"]
        current = api(f"/actions/runs/{rid}", missing=True)
        if current is None or not old_maintenance(current, repo_id, wid, protected_runs(api, repo), now, current_id):
            continue
        if current.get("updated_at") != previous.get("updated_at") or current.get("head_sha") != previous.get("head_sha"):
            continue
        archives = api(f"/actions/runs/{rid}/artifacts?per_page=1")
        if archives.get("total_count") != 0 or archives.get("artifacts") != []:
            continue
        again = api(f"/actions/runs/{rid}", missing=True)
        if again is None or again != current:
            continue
        api(f"/actions/runs/{rid}", "DELETE")
        need(api(f"/actions/runs/{rid}", missing=True) is None, "Запуск не исчез после удаления")
        deleted += 1
        print("Удалена запись ежедневного обслуживания ID", rid)
    print(f"MAINTENANCE_RUNS_PASS: проверено={len(records)} кандидатов={len(candidates)} удалено={deleted}")

def selftest_maintenance_runs():
    from copy import deepcopy
    now = dt.datetime(2027, 1, 15, tzinfo=dt.timezone.utc)
    h = "a" * 64
    repo = "Herurg123/test"
    item = {"id": 12, "workflow_id": 30, "path": MAINTENANCE_PATH, "event": "schedule",
            "head_branch": "main", "head_sha": h, "run_attempt": 1, "status": "completed",
            "conclusion": "success", "repository": {"id": 5}, "head_repository": {"id": 5},
            "created_at": "2027-01-01T00:00:00Z", "updated_at": "2027-01-01T00:00:00Z"}
    def check(v):
        need(v, "Сбой синтетической проверки очистки запусков")
    check(old_maintenance(item, 5, 30, set(), now, 99))
    for changes in ({"event":"push"}, {"event":"workflow_dispatch"}, {"conclusion":"failure"},
                    {"head_branch":"test"}, {"run_attempt":2}, {"status":"in_progress"},
                    {"workflow_id":31}, {"path":".github/workflows/windows-release-assembly.yml"},
                    {"head_repository":{"id":6}}, {"repository":{"id":6}},
                    {"updated_at":"2027-01-02T00:00:00Z"}):
        check(not old_maintenance({**item, **changes}, 5, 30, set(), now, 99))
    check(not old_maintenance(item, 5, 30, {12}, now, 99))
    check(not old_maintenance(item, 5, 30, set(), now, 12))
    calls = []
    def mock(path, method="GET", missing=False):
        if path == "":
            return {"id":5, "full_name":repo, "private":False, "visibility":"public", "default_branch":"main"}
        if path == "/actions/workflows/maintenance-inventory.yml":
            return {"id":30, "path":MAINTENANCE_PATH, "state":"active"}
        if path.startswith("/actions/workflows/30/runs?"):
            return {"total_count":1, "workflow_runs":[deepcopy(item)]}
        if path == "/actions/runs/12/artifacts?per_page=1":
            return {"total_count":0, "artifacts":[]}
        if path == "/actions/runs/12" and method == "DELETE":
            calls.append(path)
            return True
        if path == "/actions/runs/12":
            return None if calls else deepcopy(item)
        raise RuntimeError("Неожиданный синтетический запрос")
    prune_maintenance_runs(mock, repo, 5, now, 99)
    check(calls == ["/actions/runs/12"])
    calls.clear()
    def with_artifact(path, method="GET", missing=False):
        if path == "/actions/runs/12/artifacts?per_page=1":
            return {"total_count":1, "artifacts":[{"id":7}]}
        return mock(path, method, missing)
    prune_maintenance_runs(with_artifact, repo, 5, now, 99)
    check(not calls)
    print("MAINTENANCE_RUNS_SELFTEST_PASS")

if __name__ == "__main__":
    selftest()
    selftest_maintenance_runs()
    if sys.argv[1:] == ["--live"]:
        repo = os.environ["EXPECTED_REPO"]
        repo_id = int(os.environ["EXPECTED_ID"])
        need(os.environ["GITHUB_REPOSITORY"] == repo and os.environ["GITHUB_REF"] == "refs/heads/main"
             and int(os.environ["GITHUB_REPOSITORY_ID"]) == repo_id
             and os.environ["GITHUB_EVENT_NAME"] in {"push", "schedule", "workflow_dispatch"},
             "Не разрешён запуск очистки")
        api = api_factory(repo, os.environ["MAINTENANCE_TOKEN"])
        now = dt.datetime.now(dt.timezone.utc)
        clean(api, repo, repo_id, now)
        prune_maintenance_runs(api, repo, repo_id, now, int(os.environ["GITHUB_RUN_ID"]))
    else:
        need(not sys.argv[1:], "Неизвестный режим")
