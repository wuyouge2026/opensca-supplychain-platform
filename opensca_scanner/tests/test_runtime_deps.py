"""运行时依赖追踪测试。"""

from opensca_scanner.service.routers.runtime_deps import RuntimeComponent, RuntimeDepsRequest


class TestRuntimeDeps:
    """运行时依赖导入测试。"""

    def test_runtime_component_model(self):
        """验证运行时组件数据模型。"""
        comp = RuntimeComponent(name="cglib", version="3.3.0", purl="pkg:maven/cglib/cglib@3.3.0",
                                license="Apache-2.0", evidence="Spring AOP")
        assert comp.name == "cglib"
        assert comp.version == "3.3.0"
        assert comp.purl == "pkg:maven/cglib/cglib@3.3.0"
        assert comp.evidence == "Spring AOP"

    def test_runtime_component_minimal(self):
        """验证最少字段。"""
        comp = RuntimeComponent(name="test-lib")
        assert comp.name == "test-lib"
        assert comp.version == ""
        assert comp.evidence == ""

    def test_runtime_deps_request(self):
        """验证导入请求模型。"""
        req = RuntimeDepsRequest(
            project_name="my-app",
            runtime_components=[
                RuntimeComponent(name="cglib", version="3.3.0"),
                RuntimeComponent(name="javassist", version="3.29.0"),
            ],
        )
        assert req.project_name == "my-app"
        assert len(req.runtime_components) == 2
        assert req.runtime_components[0].name == "cglib"

    def test_runtime_deps_request_empty(self):
        """验证空组件列表。"""
        req = RuntimeDepsRequest(project_name="test")
        assert len(req.runtime_components) == 0
