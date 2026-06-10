import { useEffect, useState } from "react";
import {
  Card, Col, Row, Input, Select, Button, Space, Descriptions, Tag, Progress,
  Timeline, Table, Alert, Typography, Statistic, message,
} from "antd";
import { api, DetectResult } from "../api/client";
import { RiskBadge, AttackTypeTag } from "../components/RiskBadge";

const PRESETS: { label: string; type: string; content: string }[] = [
  { label: "正常搜索请求", type: "url", content: "/search?q=best laptop bag&page=2" },
  { label: "明文 SQL 注入", type: "raw", content: "' OR 1=1-- UNION SELECT username,password FROM users" },
  { label: "双重URL编码 XSS", type: "raw", content: "%253Cscript%253Ealert(document.cookie)%253C%252Fscript%253E" },
  { label: "HTML实体化 XSS", type: "raw", content: "&#60;img src=x onerror=&#97;lert(1)&#62;" },
  { label: "注释分割 SQL", type: "raw", content: "1 UNI/**/ON SEL/**/ECT null,version()--" },
  { label: "大小写扰动+编码 命令注入", type: "raw", content: "%3B%20cAt%20%2Fetc%2FpAsswd" },
  { label: "路径穿越(混合编码)", type: "raw", content: "..%252f..%252f..%252fetc%252fpasswd" },
  { label: "模板注入 SSTI", type: "raw", content: "{{ ''.__class__.__mro__[1].__subclasses__() }}" },
];

export default function SingleDetect() {
  const [type, setType] = useState("raw");
  const [content, setContent] = useState(PRESETS[2].content);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<DetectResult | null>(null);

  const run = async () => {
    if (!content.trim()) {
      message.warning("请输入待检测内容");
      return;
    }
    setLoading(true);
    try {
      setResult(await api.detect(type, content));
    } catch (e) {
      message.error("检测失败，请确认后端已启动");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <Row gutter={[16, 16]}>
      <Col xs={24} lg={10}>
        <Card title="检测输入">
          <Space direction="vertical" style={{ width: "100%" }} size="middle">
            <Select
              style={{ width: "100%" }}
              value={type}
              onChange={setType}
              options={[
                { value: "url", label: "URL（路径 + Query）" },
                { value: "body", label: "Body（JSON / 表单）" },
                { value: "headers", label: "Headers" },
                { value: "raw", label: "Raw（原始字符串）" },
              ]}
            />
            <Input.TextArea
              rows={6}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="输入 URL / Body / Headers / 原始载荷"
            />
            <Button type="primary" block loading={loading} onClick={run}>
              检测
            </Button>
            <div>
              <Typography.Text type="secondary">快速示例：</Typography.Text>
              <div style={{ marginTop: 8 }}>
                <Space wrap>
                  {PRESETS.map((p) => (
                    <Tag.CheckableTag
                      key={p.label}
                      checked={content === p.content}
                      onChange={() => {
                        setType(p.type);
                        setContent(p.content);
                      }}
                    >
                      {p.label}
                    </Tag.CheckableTag>
                  ))}
                </Space>
              </div>
            </div>
          </Space>
        </Card>
      </Col>

      <Col xs={24} lg={14}>
        {result && (
          <Space direction="vertical" style={{ width: "100%" }} size="middle">
            <Card>
              <Row gutter={16} align="middle">
                <Col span={6}>
                  <Statistic
                    title="判定"
                    value={result.is_attack ? "攻击" : "正常"}
                    valueStyle={{ color: result.is_attack ? "#cf1322" : "#52c41a" }}
                  />
                </Col>
                <Col span={6}>
                  <div style={{ color: "rgba(0,0,0,.45)" }}>风险等级</div>
                  <div style={{ marginTop: 8 }}>
                    <RiskBadge level={result.risk_level} />
                  </div>
                  <div style={{ marginTop: 8, color: "rgba(0,0,0,.45)" }}>攻击类型</div>
                  <div style={{ marginTop: 4 }}>
                    <AttackTypeTag type={result.attack_type} />
                  </div>
                </Col>
                <Col span={6}>
                  <div style={{ color: "rgba(0,0,0,.45)" }}>综合置信度</div>
                  <Progress
                    type="dashboard"
                    size={90}
                    percent={Math.round(result.confidence * 100)}
                    strokeColor={result.is_attack ? "#cf1322" : "#52c41a"}
                  />
                </Col>
                <Col span={6}>
                  <Statistic
                    title="检测耗时"
                    value={result.latency_ms}
                    precision={3}
                    suffix="ms"
                    valueStyle={{ color: result.latency_ms <= 10 ? "#52c41a" : "#cf1322" }}
                  />
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>约束 ≤ 10ms</Typography.Text>
                </Col>
              </Row>
            </Card>

            {result.explanation_detail && (
              <Alert
                type={result.is_attack ? "error" : "success"}
                showIcon
                message={result.explanation_detail.summary}
                description={
                  <ul style={{ margin: "8px 0 0", paddingLeft: 18 }}>
                    {result.explanation_detail.reasons.map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                    <li><b>处置建议：</b>{result.explanation_detail.recommendation}</li>
                  </ul>
                }
              />
            )}

            <Card title="评分构成">
              <Descriptions column={3} size="small" bordered>
                <Descriptions.Item label="规则评分">{result.scores.rule_score.toFixed(4)}</Descriptions.Item>
                <Descriptions.Item label="模型评分">{result.scores.model_score.toFixed(4)}</Descriptions.Item>
                <Descriptions.Item label="融合最终分">{result.scores.final_score.toFixed(4)}</Descriptions.Item>
              </Descriptions>
            </Card>

            <Card title="归一化还原过程" size="small">
              <Descriptions column={1} size="small">
                <Descriptions.Item label="原始输入">
                  <span className="code-block" style={{ display: "block" }}>{result.normalization.raw || "(空)"}</span>
                </Descriptions.Item>
                <Descriptions.Item label="归一化结果">
                  <span className="code-block" style={{ display: "block" }}>{result.normalization.normalized || "(空)"}</span>
                </Descriptions.Item>
                <Descriptions.Item label="解码轮数">{result.normalization.decode_rounds}</Descriptions.Item>
              </Descriptions>
              {result.normalization.transform_steps.length > 0 ? (
                <Timeline
                  style={{ marginTop: 12 }}
                  items={result.normalization.transform_steps.map((s) => ({
                    children: (
                      <div>
                        <Tag color="blue">{s.name}</Tag>
                        <div style={{ fontSize: 12, color: "#888", marginTop: 4 }}>
                          {s.before} → {s.after}
                        </div>
                      </div>
                    ),
                  }))}
                />
              ) : (
                <Typography.Text type="secondary">未发生归一化变换（输入已是规范形式）</Typography.Text>
              )}
            </Card>

            <Card title="关键特征" size="small">
              <Table
                size="small"
                pagination={false}
                rowKey="name"
                dataSource={result.key_features}
                columns={[
                  { title: "特征", dataIndex: "name" },
                  { title: "数值", dataIndex: "value", render: (v: number) => v.toFixed(4) },
                  {
                    title: "贡献",
                    dataIndex: "impact",
                    render: (v: string) => (
                      <Tag color={v === "high" ? "red" : v === "medium" ? "orange" : "default"}>{v}</Tag>
                    ),
                  },
                ]}
              />
            </Card>
          </Space>
        )}
      </Col>
    </Row>
  );
}
