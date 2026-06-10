import { useEffect, useState } from "react";
import { Layout, Menu, Typography, Tag, Space } from "antd";
import {
  DashboardOutlined,
  SafetyCertificateOutlined,
  ExperimentOutlined,
  BarChartOutlined,
  SecurityScanOutlined,
} from "@ant-design/icons";
import { Routes, Route, useNavigate, useLocation, Navigate } from "react-router-dom";
import Dashboard from "./pages/Dashboard";
import SingleDetect from "./pages/SingleDetect";
import ObfuscationLab from "./pages/ObfuscationLab";
import BatchEvaluate from "./pages/BatchEvaluate";
import { api } from "./api/client";

const { Header, Sider, Content } = Layout;

const items = [
  { key: "/dashboard", icon: <DashboardOutlined />, label: "概览看板" },
  { key: "/detect", icon: <SafetyCertificateOutlined />, label: "单条检测" },
  { key: "/lab", icon: <ExperimentOutlined />, label: "混淆实验室" },
  { key: "/evaluate", icon: <BarChartOutlined />, label: "批量评估" },
];

export default function App() {
  const navigate = useNavigate();
  const location = useLocation();
  const [modelLoaded, setModelLoaded] = useState<boolean | null>(null);

  useEffect(() => {
    api
      .health()
      .then((h) => setModelLoaded(h.model_loaded))
      .catch(() => setModelLoaded(false));
  }, []);

  return (
    <Layout style={{ minHeight: "100vh" }}>
      <Sider breakpoint="lg" collapsedWidth="0" theme="dark">
        <div style={{ height: 56, display: "flex", alignItems: "center", justifyContent: "center", color: "#fff", gap: 8 }}>
          <SecurityScanOutlined style={{ fontSize: 22, color: "#1677ff" }} />
          <span style={{ fontSize: 18, fontWeight: 700 }}>WebGuard</span>
        </div>
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[location.pathname]}
          items={items}
          onClick={(e) => navigate(e.key)}
        />
      </Sider>
      <Layout>
        <Header style={{ background: "#fff", padding: "0 24px", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <Typography.Title level={4} style={{ margin: 0 }}>
            面向混淆逃逸的 Web 攻击载荷动态检测与对抗评估平台
          </Typography.Title>
          <Space>
            {modelLoaded === null ? (
              <Tag>连接中…</Tag>
            ) : modelLoaded ? (
              <Tag color="green">模型已加载</Tag>
            ) : (
              <Tag color="red">后端/模型未就绪</Tag>
            )}
          </Space>
        </Header>
        <Content style={{ margin: 24 }}>
          <Routes>
            <Route path="/" element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<Dashboard />} />
            <Route path="/detect" element={<SingleDetect />} />
            <Route path="/lab" element={<ObfuscationLab />} />
            <Route path="/evaluate" element={<BatchEvaluate />} />
          </Routes>
        </Content>
      </Layout>
    </Layout>
  );
}
