"""模型产物精简、ONNX 导出与量化的护栏测试。

要点：
- 产物只保留**推理所需文件**（不再把 optimizer/checkpoint 带进产物）；
- ONNX 导出写入产物目录并刷新指纹与元数据（登记内容 = 实际文件）；
- 量化选项解析严格（只有明确的 int8 才触发），二分类指标计算正确。
"""

import json
import shutil
import zipfile

import pytest

from opensca_scanner.service import model_admin


@pytest.fixture(autouse=True)
def isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    yield


def _work_dir(tmp_path):
    """构造一个含推理文件与训练中间态的训练输出目录。"""
    work = tmp_path / "work"
    work.mkdir()
    (work / "config.json").write_text("{}", encoding="utf-8")
    (work / "model.safetensors").write_bytes(b"weights")
    (work / "tokenizer.json").write_text("{}", encoding="utf-8")
    (work / "training_args.bin").write_bytes(b"trainer-state")
    (work / "optimizer.pt").write_bytes(b"optimizer")
    checkpoint = work / "checkpoint-5"
    checkpoint.mkdir()
    (checkpoint / "model.safetensors").write_bytes(b"weights")
    (checkpoint / "optimizer.pt").write_bytes(b"optimizer")
    return work


def test_register_artifact_keeps_only_inference_files(tmp_path):
    work = _work_dir(tmp_path)

    meta = model_admin.register_artifact(
        "ft_keep", work, {"job_id": "job_1", "created_by": "admin", "dataset_id": "ds_1"}, {}
    )

    assert meta["inference_only"] is True
    assert sorted(meta["copied_files"]) == ["config.json", "model.safetensors", "tokenizer.json"]
    assert meta["fingerprint"]["file_count"] == 3
    excluded = meta["excluded_files"]
    assert any(item.startswith("checkpoint-") for item in excluded)
    assert any(item.endswith("optimizer.pt") for item in excluded)
    assert any(item.endswith("training_args.bin") for item in excluded)
    target = model_admin.models_dir() / "ft_keep"
    on_disk = sorted(item.name for item in target.rglob("*") if item.is_file())
    assert on_disk == ["config.json", "meta.json", "model.safetensors", "tokenizer.json"]


def test_register_artifact_rejects_empty_inference_set(tmp_path):
    work = tmp_path / "only-state"
    work.mkdir()
    (work / "optimizer.pt").write_bytes(b"optimizer")

    with pytest.raises(ValueError) as ex:
        model_admin.register_artifact("ft_bad", work, {"job_id": "job_x"}, {})

    assert "推理文件" in str(ex.value)


def test_export_onnx_writes_into_artifact_and_refreshes_fingerprint(tmp_path, monkeypatch):
    # 本用例需 torch（导出模块顶层 import torch）：在带训练依赖的环境执行，
    # 本地只装运行依赖时自动跳过——真实导出已由容器内端到端验证覆盖。
    pytest.importorskip("torch")
    work = _work_dir(tmp_path)
    model_admin.register_artifact("ft_onnx", work, {"job_id": "job_2", "created_by": "admin"}, {})
    target = model_admin.models_dir() / "ft_onnx"

    def fake_export(model_path: str, output_path: str | None = None) -> None:
        onnx_dir = target / "onnx"
        onnx_dir.mkdir(parents=True, exist_ok=True)
        (onnx_dir / "model.onnx").write_bytes(b"onnx-bytes")
        (onnx_dir / "tokenizer.json").write_text("{}", encoding="utf-8")

    monkeypatch.setattr(
        "opensca_scanner.scripts.fine_tune.export_onnx.export_to_onnx", fake_export, raising=True
    )

    meta = model_admin.export_onnx_for_artifact("ft_onnx")

    assert sorted(meta["onnx"]["files"]) == ["model.onnx", "tokenizer.json"]
    assert meta["onnx"]["file_sizes"]["model.onnx"] > 0
    assert (target / "onnx" / "model.onnx").is_file()
    assert "onnx/model.onnx" in meta["fingerprint"]["files"]
    persisted = json.loads((target / "meta.json").read_text(encoding="utf-8"))
    assert persisted["onnx"]["files"]


def test_export_onnx_unknown_artifact_is_404_via_endpoint():
    from fastapi import HTTPException

    from opensca_scanner.service.routers.internal_models import export_onnx

    with pytest.raises(HTTPException) as ex:
        export_onnx("ft_missing", quantize="", actor="admin")
    assert ex.value.status_code == 404


def test_wants_int8_helper_is_strict():
    """量化选项解析：只有明确的 int8 才触发量化（避免误触）。"""
    assert model_admin._wants_int8("int8")
    assert model_admin._wants_int8("INT8")
    assert model_admin._wants_int8("true")
    assert not model_admin._wants_int8("")
    assert not model_admin._wants_int8("fp16")
    assert not model_admin._wants_int8(None)


def test_binary_metrics_computation():
    """二分类指标计算（正类=恶意）。"""
    labels = [1, 1, 0, 0]
    assert model_admin._binary_metrics([1, 1, 0, 0], labels)["f1"] == 1.0
    partial = model_admin._binary_metrics([1, 0, 0, 0], labels)
    assert partial["precision"] == 1.0
    assert partial["recall"] == 0.5
    none_positive = model_admin._binary_metrics([0, 0, 0, 0], labels)
    assert none_positive["precision"] == 0.0 and none_positive["recall"] == 0.0


def test_onnx_zip_packs_exported_files(tmp_path):
    """ONNX 交付包：把产物目录下的 onnx/ 打成 ZIP。

    为什么要打包：导出功能的交付形态统一为“附件下载到本地”，
    而 ONNX 是一个目录（模型 + 外部权重 + tokenizer），单文件下载会漏文件。
    """
    work = _work_dir(tmp_path)
    model_admin.register_artifact(
        "ft_zip", work, {"job_id": "job_z", "created_by": "admin", "dataset_id": "ds_z"}, {}
    )
    onnx_dir = model_admin.models_dir() / "ft_zip" / "onnx"
    onnx_dir.mkdir()
    (onnx_dir / "model.onnx").write_bytes(b"onnx-bytes")
    (onnx_dir / "model.onnx_data").write_bytes(b"external-weights")
    (onnx_dir / "tokenizer.json").write_text("{}", encoding="utf-8")

    archive, filename = model_admin.onnx_zip("ft_zip")
    try:
        assert filename == "model-ft_zip-onnx.zip"
        with zipfile.ZipFile(archive) as bundle:
            assert sorted(bundle.namelist()) == ["model.onnx", "model.onnx_data", "tokenizer.json"]
            assert bundle.read("model.onnx") == b"onnx-bytes"
    finally:
        shutil.rmtree(archive.parent, ignore_errors=True)


def test_onnx_zip_requires_export_first(tmp_path):
    """还没导出 ONNX 时要明确报错，而不是回一个空包（空包会被当成“下载成功”）。"""
    work = _work_dir(tmp_path)
    model_admin.register_artifact(
        "ft_no_onnx", work, {"job_id": "job_n", "created_by": "admin", "dataset_id": "ds_n"}, {}
    )

    with pytest.raises(ValueError, match="还没导出 ONNX"):
        model_admin.onnx_zip("ft_no_onnx")


def test_onnx_zip_marks_int8_variant_in_filename(tmp_path):
    """变体要体现在文件名上：否则本地拿到两个同名 ZIP，分不清 fp32 与 int8。"""
    work = _work_dir(tmp_path)
    model_admin.register_artifact(
        "ft_int8", work, {"job_id": "job_i", "created_by": "admin", "dataset_id": "ds_i"}, {}
    )
    onnx_dir = model_admin.models_dir() / "ft_int8" / "onnx"
    onnx_dir.mkdir()
    (onnx_dir / "model.int8.onnx").write_bytes(b"quantized")

    archive, filename = model_admin.onnx_zip("ft_int8", quantize="int8")
    try:
        assert filename == "model-ft_int8-onnx-int8.zip"
    finally:
        shutil.rmtree(archive.parent, ignore_errors=True)


def test_fingerprint_keys_use_posix_separators(tmp_path):
    """指纹键必须跨平台稳定（容器内 Linux、开发机 Windows 要算出同一份清单）。

    此前用 str(relative_to())，Windows 上会得到 ``onnx\\model.onnx``，
    与容器里算出/落库的 ``onnx/model.onnx`` 对不上，指纹比对因此永远"不一致"。
    """
    root = tmp_path / "artifact"
    (root / "onnx").mkdir(parents=True)
    (root / "onnx" / "model.onnx").write_bytes(b"onnx-bytes")
    (root / "config.json").write_text("{}", encoding="utf-8")

    keys = sorted(model_admin.fingerprint_directory(root)["files"])

    assert keys == ["config.json", "onnx/model.onnx"]
    assert all("\\" not in key for key in keys)
