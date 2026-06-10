import { useState } from "react";
import { Card, Col, Row, Button, Space, Statistic, Table, Alert, Select, message, Typography } from "antd";
import ReactECharts from "echarts-for-react";
import { api, EvalReport } from "../api/client";
import { ATTACK_TYPE_CN } from "../components/RiskBadge";

const DATASETS = [
  { value: "data/demo/eval_samples.json", label: "默认综合评估集（1000条）" },
  { value: "data/processed/test_basic_attack.json", label: "基础攻击（无混淆）" },
  { value: "data/processed/test_basic_obf.json", label: "基础混淆" },
  { value: "data/processed/test_heavy_obf.json", label: "高强度混淆" },
  { value: "data/processed/test_unknown_obf.json", label: "未知载荷泛化" },
  { value: "data/processed/test_normal_noisy.json", label: "高噪声正常（误报检验）" },
];

export default function BatchEvaluate() {
  const [dataset, setDataset] = useState(DATASETS[0].value);
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<EvalReport | null>(null);

  const run = async () => {
    setLoading(true);
    try {
      setReport(await api.evaluate(dataset));
    } catch {
      message.error("评估失败，请确认后端已启动且数据集存在");
    } finally {
      setLoading(false);
    }
  };

  const attackChart = report && {
    tooltip: { trigger: "axis" },
    grid: { left: 10, right: 20, bottom: 10, containLabel: true },
    xAxis: { type: "value", max: 1, axisLabel: { formatter: (v: number) => `${(v * 100).toFixed(0)}%` } },
    yAxis: {
      type: "category",
      data: report.by_attack_type.map((r) => ATTACK_TYPE_CN[r.attack_type] || r.attack_type),
    },
    series: [
      {
        type: "bar",
        data: report.by_attack_type.map((r) => +(r.recall * 100).toFixed(2)),
        itemStyle: { color: "#1677ff" },
        label: { show: true, position: "right", formatter: "{c}%" },
      },
    ],
  };

  const obfChart = report && {
    tooltip: { trigger: "axis" },
    grid: { left: 10, right: 20, bottom: 10, containLabel: true },
    xAxis: { type: "value", max: 1, axisLabel: { formatter: (v: number) => `${(v * 100).toFixed(0)}%` } },
    yAxis: { type: "category", data: report.by_obfuscation_type.map((r) => r.obfuscation_type) },
    series: [
      {
        type: "bar",
        data: report.by_obfuscation_type.map((r) => +(r.recall * 100).toFixed(2)),
        itemStyle: { color: "#52c41a" },
        label: { show: true, position: "right", formatter: "{c}%" },
      },
    ],
  };

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Card title="批量评估">
        <Space wrap>
          <Select style={{ width: 320 }} value={dataset} onChange={setDataset} options={DATASETS} />
          <Button type="primary" loading={loading} onClick={run}>运行评估</Button>
        </Space>
      </Card>

      {!report && <Alert type="info" showIcon message="选择测试集后点击「运行评估」，将对样本逐条检测并统计指标。" />}

      {report && (
        <>
          <Row gutter={[16, 16]}>
            <Col xs={12} md={6}><Card><Statistic title="样本总数" value={report.total} /></Card></Col>
            <Col xs={12} md={6}><Card><Statistic title="检出率 Recall" value={report.recall * 100} precision={2} suffix="%" valueStyle={{ color: "#52c41a" }} /></Card></Col>
            <Col xs={12} md={6}><Card><Statistic title="误报率 FPR" value={report.false_positive_rate * 100} precision={2} suffix="%" valueStyle={{ color: "#fa8c16" }} /></Card></Col>
            <Col xs={12} md={6}><Card><Statistic title="漏报率 FNR" value={report.false_negative_rate * 100} precision={2} suffix="%" valueStyle={{ color: "#cf1322" }} /></Card></Col>
            <Col xs={12} md={6}><Card><Statistic title="准确率" value={report.accuracy * 100} precision={2} suffix="%" /></Card></Col>
            <Col xs={12} md={6}><Card><Statistic title="精确率" value={report.precision * 100} precision={2} suffix="%" /></Card></Col>
            <Col xs={12} md={6}><Card><Statistic title="F1" value={report.f1} precision={4} valueStyle={{ color: "#1677ff" }} /></Card></Col>
            <Col xs={12} md={6}>
              <Card>
                <Statistic title="平均/P95 耗时" value={report.avg_latency_ms} precision={2} suffix={`/ ${report.p95_latency_ms}ms`}
                  valueStyle={{ color: report.p95_latency_ms <= 10 ? "#52c41a" : "#cf1322" }} />
              </Card>
            </Col>
          </Row>

          <Row gutter={[16, 16]}>
            <Col xs={24} md={12}>
              <Card title="按攻击类型召回率">
                {attackChart && <ReactECharts option={attackChart} style={{ height: 280 }} />}
              </Card>
            </Col>
            <Col xs={24} md={12}>
              <Card title="按混淆类型召回率">
                {obfChart && <ReactECharts option={obfChart} style={{ height: 280 }} />}
              </Card>
            </Col>
          </Row>

          {report.confusion && (
            <Card title="混淆矩阵">
              <Table
                size="small"
                pagination={false}
                dataSource={[
                  { key: 1, r: "实际攻击", p1: `${report.confusion.tp} (TP)`, p0: `${report.confusion.fn} (FN)` },
                  { key: 2, r: "实际正常", p1: `${report.confusion.fp} (FP)`, p0: `${report.confusion.tn} (TN)` },
                ]}
                columns={[
                  { title: "", dataIndex: "r" },
                  { title: "预测攻击", dataIndex: "p1" },
                  { title: "预测正常", dataIndex: "p0" },
                ]}
              />
            </Card>
          )}

          <Card title="分组明细">
            <Row gutter={16}>
              <Col span={12}>
                <Typography.Text strong>按攻击类型</Typography.Text>
                <Table
                  size="small" pagination={false} rowKey="attack_type" style={{ marginTop: 8 }}
                  dataSource={report.by_attack_type}
                  columns={[
                    { title: "类型", dataIndex: "attack_type", render: (t) => ATTACK_TYPE_CN[t] || t },
                    { title: "召回率", dataIndex: "recall", render: (v) => `${(v * 100).toFixed(2)}%` },
                    { title: "样本数", dataIndex: "count" },
                  ]}
                />
              </Col>
              <Col span={12}>
                <Typography.Text strong>按混淆类型</Typography.Text>
                <Table
                  size="small" pagination={false} rowKey="obfuscation_type" style={{ marginTop: 8 }}
                  dataSource={report.by_obfuscation_type}
                  columns={[
                    { title: "混淆类型", dataIndex: "obfuscation_type" },
                    { title: "召回率", dataIndex: "recall", render: (v) => `${(v * 100).toFixed(2)}%` },
                    { title: "样本数", dataIndex: "count" },
                  ]}
                />
              </Col>
            </Row>
          </Card>
        </>
      )}
    </Space>
  );
}
