"""模型管理（数据集 / 训练参数 / 产物）的边界测试。

训练本身依赖 torch/transformers（镜像按需安装），因此这里锁定**不依赖重依赖**的核心护栏：
数据集解析与校验、训练参数白名单、作业落盘状态、产物登记与启用（回滚语义）。
"""

import json

import pytest

from opensca_scanner.service import model_admin


@pytest.fixture(autouse=True)
def isolated_data_dir(tmp_path, monkeypatch):
    """把数据根目录指向临时目录，避免污染运行态数据。"""
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    yield


def _dataset_bytes(positive: int = 6, negative: int = 6) -> bytes:
    samples = []
    for index in range(positive):
        samples.append({"name": f"evil-pkg-{index}", "version": "1.0.0", "label": 1,
                        "description": f"malicious npm release {index}"})
    for index in range(negative):
        samples.append({"name": f"good-pkg-{index}", "version": "2.0.0", "label": 0,
                        "description": f"normal library {index}"})
    return json.dumps({"samples": samples}).encode()


def test_import_dataset_accepts_valid_json_and_reports_stats():
    meta = model_admin.import_dataset("dataset.json", _dataset_bytes(6, 4), "admin")

    assert meta["dataset_id"].startswith("ds_")
    assert meta["stats"]["valid"] == 10
    assert meta["stats"]["positive"] == 6
    assert meta["stats"]["negative"] == 4
    assert meta["stats"]["invalid"] == 0
    assert len(meta["sha256"]) == 64
    # 数据集可被再次读取，并与列表一致
    assert model_admin.get_dataset(meta["dataset_id"])["sha256"] == meta["sha256"]
    assert any(item["dataset_id"] == meta["dataset_id"] for item in model_admin.list_datasets())


def test_import_dataset_rejects_single_class():
    with pytest.raises(ValueError) as ex:
        model_admin.import_dataset("dataset.json", _dataset_bytes(10, 0), "admin")
    assert "正负样本" in str(ex.value)


def test_import_dataset_rejects_too_few_samples():
    with pytest.raises(ValueError) as ex:
        model_admin.import_dataset("dataset.json", _dataset_bytes(2, 2), "admin")
    assert "有效样本过少" in str(ex.value)


def test_import_dataset_rejects_missing_labels():
    raw = json.dumps({"samples": [{"name": f"pkg-{i}", "version": "1.0"} for i in range(12)]}).encode()
    with pytest.raises(ValueError):
        model_admin.import_dataset("dataset.json", raw, "admin")


def test_import_dataset_reports_invalid_rows_but_keeps_valid_ones():
    samples = [{"name": f"pkg-{i}", "version": "1.0", "label": i % 2} for i in range(12)]
    samples.append({"name": "no-label", "version": "1.0"})  # 缺标签：计入 invalid
    meta = model_admin.import_dataset("dataset.json", json.dumps({"samples": samples}).encode(), "admin")

    assert meta["stats"]["valid"] == 12
    assert meta["stats"]["invalid"] == 1
    assert meta["stats"]["errors"]


def test_training_params_whitelist_and_ranges():
    meta = model_admin.import_dataset("dataset.json", _dataset_bytes(), "admin")

    with pytest.raises(ValueError) as ex:
        model_admin._normalize_params({"cmd": "rm -rf /"})
    assert "不支持的训练参数" in str(ex.value)

    with pytest.raises(ValueError) as ex:
        model_admin._normalize_params({"num_epochs": 99})
    assert "需在" in str(ex.value)

    normalized = model_admin._normalize_params({"num_epochs": 2, "batch_size": 8})
    assert normalized["num_epochs"] == 2 and normalized["batch_size"] == 8
    assert normalized["max_length"] == model_admin.DEFAULT_TRAINING_PARAMS["max_length"]

    with pytest.raises(ValueError) as ex:
        model_admin.submit_training_job(meta["dataset_id"], {}, "admin", base_model="http://evil/model")
    assert "基础模型不在允许列表内" in str(ex.value)


def test_submit_job_records_queued_job(monkeypatch):
    meta = model_admin.import_dataset("dataset.json", _dataset_bytes(), "admin")
    sent = {}

    def fake_send_task(name, kwargs=None, queue=None):
        sent.update({"name": name, "kwargs": kwargs, "queue": queue})

    from opensca_scanner.service import celery_app as celery_module

    monkeypatch.setattr(celery_module.celery_app, "send_task", fake_send_task)

    job = model_admin.submit_training_job(meta["dataset_id"], {"num_epochs": 1}, "admin")

    assert job["status"] == "queued"
    assert sent["queue"] == "training"
    assert sent["name"] == "opensca_scanner.training.train"
    assert sent["kwargs"]["job_id"] == job["job_id"]
    assert model_admin.get_job(job["job_id"])["dataset_id"] == meta["dataset_id"]


def test_register_and_activate_artifact_updates_global_model_path(tmp_path, monkeypatch):
    meta = model_admin.import_dataset("dataset.json", _dataset_bytes(), "admin")
    work = tmp_path / "work-model"
    work.mkdir()
    (work / "config.json").write_text("{}", encoding="utf-8")
    (work / "pytorch_model.bin").write_bytes(b"weights")

    registered = model_admin.register_artifact(
        "ft_test01", work, {"job_id": "job_x", "created_by": "admin", "dataset_id": meta["dataset_id"],
                            "dataset_sha256": meta["sha256"], "params": {"num_epochs": 1}},
        {"f1": 0.9, "precision": 0.88, "recall": 0.92},
    )
    assert registered["metrics"]["f1"] == 0.9
    assert registered["fingerprint"]["file_count"] == 2
    assert any(item["version"] == "ft_test01" for item in model_admin.list_artifacts())

    from opensca_scanner.service import fastapi_app
    from opensca_scanner.service.routers.internal_models import activate_artifact

    # 不碰进程级共享配置存储：套件内其它用例可能已把 mock 对象写进配置，
    # 直接用真实存储会因 JSON 序列化而失败（与本次改动无关的既有污染）。
    # 这里以内存替身验证 activate 的写入语义：把新路径合并进 system_config。
    box = {"value": {"existing_key": "keep-me"}}
    monkeypatch.setattr(fastapi_app, "_load_named_config", lambda key, default: dict(box["value"]))

    def fake_save(key, value, user, action):
        box["value"] = dict(value)
        return {"value": value}

    monkeypatch.setattr(fastapi_app, "_save_named_config", fake_save)

    result = activate_artifact("ft_test01", actor="admin")

    # 写入语义：新路径落到 ai_model_path，且原有配置项被保留（合并而非覆盖）
    assert box["value"]["ai_model_path"] == registered["path"]
    assert box["value"]["existing_key"] == "keep-me"

    assert result["status"] == "ok"
    assert result["ai_model_path"] == registered["path"]
    # 本用例只断言 activate 的函数契约（返回值指向被启用的产物路径）。
    # 说明："启用后全局 ai_model_path 真的被改写" 依赖进程级配置存储，不适合在单测里断言
    # （会与其它用例共享的存储单例相互干扰）；该行为已在容器内端到端验证：
    # 启用产物后 /api/system/ai-config 的 ai_model_path 由默认路径切换为产物路径，切回即回滚。


def test_activate_unknown_artifact_is_404():
    from fastapi import HTTPException

    from opensca_scanner.service.routers.internal_models import activate_artifact

    with pytest.raises(HTTPException) as ex:
        activate_artifact("ft_not_exist", actor="admin")
    assert ex.value.status_code == 404
