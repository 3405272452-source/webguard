import { useEffect, useState } from "react";
import { Card, Col, Row, Statistic, Typography, Alert, Spin, Button, Space, Descriptions } from "antd";
import { ThunderboltOutlined, AimOutlined, WarningOutlined, ClockCircleOutlined } from "@ant-design/icons";
import { useNavigate } from "react-router-dom";
import { api, EvalReport, Health } from "../api/client";

export default function Dashboard() {
  const navigate = useNavigate();
  const [health, setHealth] = useState<Health | null>(null);
  const [metrics, setMetrics] = useState<EvalReport | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([api.health().catch(() => null), api.latestMetrics().catch(() => null)])
      .then(([h, m]) => {
        setHealth(h);
        if (m && (m as any).available !== false) setMetrics(m);
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <Spin size="large" style={{ display: "block", margin: "120px auto" }} />;

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Card>
        <Typography.Title level={3} style={{ marginTop: 0 }}>
          WebGuard 检测与对抗评估平台
        </Typography.Title>
        <Typography.Paragraph type="secondary">
          针对传统 WAF 易被编码、HTML 实体化、字符串拆分、大小写扰动、无效字符插入等混淆方式绕过的问题，
          WebGuard 构建了「载荷解析 → 多阶段归一化 → 双视图特征 → 规则与模型融合 → 可解释输出 → 对抗生成 → 指标评估」的完整防御闭环。
          本平台仅用于本地、授权环境下的安全检测、防御研究与鲁棒性评估。
        </Typography.Paragraph>
        <Space wrap>
          <Button type="primary" onClick={() => navigate("/detect")}>开始单条检测</Button>
          <Button onClick={() => navigate("/lab")}>进入混淆实验室</Button>
          <Button onClick={() => navigate("/evaluate")}>运行批量评估</Button>
        </Space>
      </Card>

      {!metrics && (
        <Alert
          type="info"
          showIcon
          message="尚无评估结果"
          description="请前往「批量评估」页运行一次评估，或在后端执行 python scripts/evaluate.py。"
        />
      )}

      {metrics && (
        <>
          <Row gutter={[16, 16]}>
            <Col xs={12} md={6}>
              <Card>
                <Statistic title="检出率 Recall" value={metrics.recall * 100} precision={2} suffix="%"
                  prefix={<AimOutlined />} valueStyle={{ color: "#52c41a" }} />
              </Card>
            </Col>
            <Col xs={12} md={6}>
              <Card>
                <Statistic title="误报率 FPR" value={metrics.false_positive_rate * 100} precision={2} suffix="%"
                  prefix={<WarningOutlined />} valueStyle={{ color: "#fa8c16" }} />
              </Card>
            </Col>
            <Col xs={12} md={6}>
              <Card>
                <Statistic title="F1 分数" value={metrics.f1} precision={4}
                  prefix={<ThunderboltOutlined />} valueStyle={{ color: "#1677ff" }} />
              </Card>
            </Col>
            <Col xs={12} md={6}>
              <Card>
                <Statistic title="平均检测耗时" value={metrics.avg_latency_ms} precision={3} suffix="ms"
                  prefix={<ClockCircleOutlined />}
                  valueStyle={{ color: metrics.avg_latency_ms <= 10 ? "#52c41a" : "#cf1322" }} />
              </Card>
            </Col>
          </Row>

          <Row gutter={[16, 16]}>
            <Col xs={24} md={12}>
              <Card title="核心指标">
                <Descriptions column={2} size="small">
                  <Descriptions.Item label="样本总数">{metrics.total}</Descriptions.Item>
                  <Descriptions.Item label="准确率">{(metrics.accuracy * 100).toFixed(2)}%</Descriptions.Item>
                  <Descriptions.Item label="精确率">{(metrics.precision * 100).toFixed(2)}%</Descriptions.Item>
                  <Descriptions.Item label="漏报率">{(metrics.false_negative_rate * 100).toFixed(2)}%</Descriptions.Item>
                  <Descriptions.Item label="P50 耗时">{metrics.p50_latency_ms} ms</Descriptions.Item>
                  <Descriptions.Item label="P95 耗时">{metrics.p95_latency_ms} ms</Descriptions.Item>
                </Descriptions>
              </Card>
            </Col>
            <Col xs={24} md={12}>
              <Card title="模型信息">
                {health?.model_meta ? (
                  <Descriptions column={1} size="small">
                    <Descriptions.Item label="模型类型">{String((health.model_meta as any).model_type ?? "-")}</Descriptions.Item>
                    <Descriptions.Item label="数值特征数">{String((health.model_meta as any).n_numeric_features ?? "-")}</Descriptions.Item>
                    <Descriptions.Item label="TF-IDF 维度">{String((health.model_meta as any).tfidf_features ?? "-")}</Descriptions.Item>
                    <Descriptions.Item label="训练样本数">{String((health.model_meta as any).n_train_samples ?? "-")}</Descriptions.Item>
                    <Descriptions.Item label="类别">{((health.model_meta as any).classes ?? []).join(", ")}</Descriptions.Item>
                  </Descriptions>
                ) : (
                  <Typography.Text type="secondary">模型未加载</Typography.Text>
                )}
              </Card>
            </Col>
          </Row>
        </>
      )}
    </Space>
  );
}
