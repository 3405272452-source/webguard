import { useEffect, useState } from "react";
import {
  Card, Col, Row, Input, Select, Button, Space, Table, Tag, InputNumber, Switch,
  Typography, Statistic, Alert, message,
} from "antd";
import { api, ObfuscateResult } from "../api/client";
import { AttackTypeTag } from "../components/RiskBadge";

const STRATEGY_CN: Record<string, string> = {
  url_encode: "URL编码",
  double_url_encode: "双重URL编码",
  html_entity: "HTML实体化",
  unicode_escape: "Unicode转义",
  case_randomize: "大小写扰动",
  space_insert: "空白插入",
  comment_insert: "注释插入",
  noise_insert: "噪声插入",
  string_split: "字符串拆分",
};

export default function ObfuscationLab() {
  const [base, setBase] = useState("' OR 1=1-- UNION SELECT username,password FROM users");
  const [strategies, setStrategies] = useState<string[]>([]);
  const [allStrategies, setAllStrategies] = useState<string[]>([]);
  const [count, setCount] = useState(10);
  const [combine, setCombine] = useState(true);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ObfuscateResult | null>(null);

  useEffect(() => {
    api.strategies().then((r) => setAllStrategies(r.strategies)).catch(() => {});
  }, []);

  const run = async () => {
    if (!base.trim()) {
      message.warning("请输入基础载荷");
      return;
    }
    setLoading(true);
    try {
      setResult(await api.obfuscate(base, strategies.length ? strategies : null, count, combine));
    } catch {
      message.error("生成失败，请确认后端已启动");
    } finally {
      setLoading(false);
    }
  };

  // 规则基线模拟：仅当混淆后载荷仍含明文关键字才命中（用于对比展示）
  const detectedCount = result?.variants.filter((v) => v.detection?.is_attack).length ?? 0;

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Alert
        type="info"
        showIcon
        message="混淆实验室"
        description="对本地攻击样本自动生成混淆变种，并实时检测，验证 WebGuard 对各类混淆逃逸的鲁棒性。仅在本地授权环境中运行，不向任何外部系统发送请求。"
      />

      <Card title="混淆配置">
        <Row gutter={[16, 16]}>
          <Col xs={24} md={16}>
            <Input.TextArea rows={3} value={base} onChange={(e) => setBase(e.target.value)} placeholder="输入基础攻击载荷（本地测试样本）" />
          </Col>
          <Col xs={24} md={8}>
            <Space direction="vertical" style={{ width: "100%" }}>
              <Select
                mode="multiple"
                allowClear
                style={{ width: "100%" }}
                placeholder="选择混淆策略（默认全部）"
                value={strategies}
                onChange={setStrategies}
                options={allStrategies.map((s) => ({ value: s, label: STRATEGY_CN[s] || s }))}
              />
              <Space>
                生成数量：<InputNumber min={1} max={50} value={count} onChange={(v) => setCount(v || 10)} />
                组合混淆：<Switch checked={combine} onChange={setCombine} />
              </Space>
              <Button type="primary" block loading={loading} onClick={run}>生成并检测</Button>
            </Space>
          </Col>
        </Row>
      </Card>

      {result && (
        <>
          <Row gutter={[16, 16]}>
            <Col xs={12} md={6}>
              <Card><Statistic title="生成变体数" value={result.generated_count} /></Card>
            </Col>
            <Col xs={12} md={6}>
              <Card>
                <Statistic title="WebGuard 检出" value={detectedCount} suffix={`/ ${result.generated_count}`}
                  valueStyle={{ color: "#52c41a" }} />
              </Card>
            </Col>
            <Col xs={12} md={6}>
              <Card>
                <Statistic title="检出率" precision={1} suffix="%"
                  value={result.generated_count ? (detectedCount / result.generated_count) * 100 : 0}
                  valueStyle={{ color: "#1677ff" }} />
              </Card>
            </Col>
            <Col xs={12} md={6}>
              <Card>
                <div style={{ color: "rgba(0,0,0,.45)" }}>原始载荷判定</div>
                <div style={{ marginTop: 12 }}>
                  <AttackTypeTag type={result.base_detection.attack_type} />
                  <span style={{ marginLeft: 8 }}>{(result.base_detection.confidence * 100).toFixed(1)}%</span>
                </div>
              </Card>
            </Col>
          </Row>

          <Card title="混淆变体检测结果">
            <Table
              size="small"
              rowKey="id"
              dataSource={result.variants}
              pagination={{ pageSize: 8 }}
              columns={[
                {
                  title: "混淆策略",
                  dataIndex: "strategies",
                  width: 200,
                  render: (s: string[]) => (
                    <Space wrap size={[0, 4]}>
                      {s.map((x) => <Tag key={x} color="geekblue">{STRATEGY_CN[x] || x}</Tag>)}
                    </Space>
                  ),
                },
                {
                  title: "混淆后载荷",
                  dataIndex: "payload",
                  render: (p: string) => (
                    <span className="code-block" style={{ display: "block", maxHeight: 80, overflow: "auto" }}>{p}</span>
                  ),
                },
                {
                  title: "WebGuard",
                  dataIndex: "detection",
                  width: 130,
                  render: (d) =>
                    d ? (
                      <Tag color={d.is_attack ? "red" : "default"}>
                        {d.is_attack ? "检出" : "漏报"} {(d.confidence * 100).toFixed(0)}%
                      </Tag>
                    ) : "-",
                },
                {
                  title: "耗时",
                  dataIndex: "detection",
                  width: 90,
                  render: (d) => (d ? `${d.latency_ms.toFixed(2)}ms` : "-"),
                },
              ]}
            />
            <Typography.Paragraph type="secondary" style={{ marginTop: 12, marginBottom: 0 }}>
              说明：传统静态规则检测面对编码、实体化、注释分割、大小写扰动等混淆通常会大量漏报；
              WebGuard 通过多阶段归一化 + 双视图特征 + 字符级 n-gram，能够在还原后稳定识别。
            </Typography.Paragraph>
          </Card>
        </>
      )}
    </Space>
  );
}
