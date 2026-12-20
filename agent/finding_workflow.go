package agent

import (
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const findingIDGuidance = "\n\n**漏洞编号约定**：finding_id 是独立漏洞记录 ID；finding_node_id 是探索节点 ID。list_findings / list_task_findings / node_detail / get_task_node_detail 的 id 保留为探索节点 ID，应从同一返回的 finding_id 读取独立编号。get_finding_traffic / bind_finding_traffic 用独立 finding_id。旧 update_finding_report 的 finding_id 参数仍传 finding_node_id。不要把 report_finding 第一行的数字用于证据工具，也不要遇到编号错误后猜测其他数字。"

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	return FindingTrafficBindingEnabled != nil && FindingTrafficBindingEnabled()
}

// findingLanguageNote asks every reporter to write the finding's display fields in
// English (the operator UI and reports are English; agent prompts stay Chinese).
// Raw evidence is kept verbatim. Appended in code, so it also applies to databases
// whose report_finding description/prompt were seeded or edited earlier.
const findingLanguageNoteEN = "\n\n**Language**: name (vulnerability name), vulnclass (vulnerability class) and summary must be written in **English**, " +
	"e.g. vulnclass=\"Information Disclosure\", name=\"Reflected XSS in search parameter\"; " +
	"paste commands, requests/responses and output in evidence verbatim, untranslated."

const findingIDGuidanceEN = "\n\n**Finding id convention**: finding_id is the independent finding record ID; finding_node_id is the exploration node ID. The id in list_findings / list_task_findings / node_detail / get_task_node_detail stays the exploration node ID; read the independent number from the finding_id of the same result. get_finding_traffic / bind_finding_traffic use the independent finding_id. The finding_id parameter of the old update_finding_report still takes finding_node_id. Do not use the number on the first line of report_finding for evidence tools, and do not guess other numbers after an id error."

const findingLanguageNote = "\n\n**语言**：name（漏洞名称）、vulnclass（漏洞类别）、summary（摘要）必须用**英文（English）**填写，" +
	"例如 vulnclass=\"Information Disclosure\"、name=\"Reflected XSS in search parameter\"；" +
	"evidence 中的命令、请求/响应、输出原文照贴，不要翻译。"

// findingWorkflowTools applies the finding workflow decorations, then the language
// note on report_finding.
func findingWorkflowTools(lang Lang, agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	out, guidance := findingWorkflowToolsBase(lang, agentKey, tools)
	for i, tool := range out {
		if tool.Name() == "report_finding" {
			out[i] = DecorateTool(tool, tool.Description()+lang.T(findingLanguageNote, findingLanguageNoteEN), tool.InputSchema())
		}
	}
	return out, guidance
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowToolsBase(lang Lang, agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = lang.T("\n默认由报告 Agent 在编写报告前核对并绑定流量。上报者在 evidence 中保留验证命令、关键输出、已有的真实流量 ID 及其用途，供报告 Agent 对照执行记录核实；无需为绑定额外查包。兼容显式即时绑定：traffic_refs 或 evidence_hint_id 可提交已核实的引用，后者读取本任务指定 hint 的结构化引用；任一无效则本次上报全部失败。TCP/无包不需要这些可选参数。返回 finding_id 与 finding_node_id 分别表示独立记录和探索节点。", `
By default the report agent checks and binds traffic before writing the report. The reporter keeps the verification commands, key output, any real traffic IDs and their purpose in evidence, so the report agent can check them against the execution record; no extra packet lookups are needed for binding. Explicit immediate binding is still supported: traffic_refs or evidence_hint_id can submit verified references; the latter reads the structured references of the given hint in this task. If any one is invalid, the whole report fails. TCP/no-packet cases do not need these optional parameters. The returned finding_id and finding_node_id are the independent record and the exploration node respectively.`)
		case "add_hint", "add_task_hint":
			note = lang.T("\n交接已确认漏洞时，在对应提示的 traffic_refs 中保留已核实流量的 ID、用途、说明和顺序（单条放顶层，批量放对应 hints 元素），并在 text 中说明它证明的具体漏洞。调用方不能只交接文字而丢弃已有流量引用。未核实的候选不能作为证据传递。", `
When handing over a confirmed vulnerability, keep the IDs, purpose, notes and order of the verified traffic in the hint's traffic_refs (single item at top level, batches in the matching hints element), and say in text which specific vulnerability it proves. A caller must not hand over only text and drop existing traffic references. Unverified candidates cannot be passed on as evidence.`)
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = lang.T(findingIDGuidance, findingIDGuidanceEN)
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = lang.T("\n\n**流量证据交接（可选）**：自动绑定默认由报告 Agent 在漏洞入库后、编写报告前完成。上报者应在 evidence 保留验证命令、关键输出、已有真实流量 ID 及其用途，任务中带 intent_id，便于报告 Agent 追溯；不必为了绑定额外查包。Auto / Planner 代为上报时不要丢弃执行者已有的引用。add_hint / add_task_hint 可用 traffic_refs 交接；显式即时绑定仍兼容 report_finding 的 traffic_refs / evidence_hint_id。TCP 或无包时正常登记，不能猜测 ID，也不能仅为补包重复探测。", `

**Traffic evidence handover (optional)**: by default the report agent does the automatic binding after the finding is stored and before the report is written. The reporter should keep the verification commands, key output, any real traffic IDs and their purpose in evidence, with intent_id inside a task, so the report agent can trace them; no extra packet lookups are needed just for binding. When Auto / Planner report on someone's behalf, do not drop the executor's existing references. add_hint / add_task_hint can hand over with traffic_refs; explicit immediate binding still works with report_finding's traffic_refs / evidence_hint_id. Register normally for TCP or no-packet cases; never guess IDs and never re-probe just to obtain packets.`)
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += lang.T("\n平台对话没有任务上下文时，不直接调用 report_finding；通过 add_task_hint 向已有对应任务交接，由任务 Agent 登记，并用 list_task_findings 核对结果。", `
In a platform conversation without task context, do not call report_finding directly; hand over to the matching existing task with add_task_hint so the task's agent registers it, and check the result with list_task_findings.`)
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += lang.T("\n判定目标完成前，先完成本次已有证据的上报/交接。不要在证据交接尚未完成时仅因文字漏洞已登记就结束任务、取消 Worker；无包不要求等待或强行抓包。", `
Before declaring a goal complete, finish reporting/handing over the evidence you already have. Do not end the task or cancel workers just because a text-only vulnerability is registered while the evidence handover is unfinished; no-packet cases do not require waiting or forced capture.`)
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += lang.T("\n\n**报告前自动关联流量（已开启）**：你负责为本次触发的漏洞核对并绑定流量，再撰写报告。先从 report_finding 返回 JSON 或 get_task_node_detail / list_task_findings 取得明确的 finding_id 与 finding_node_id。读取漏洞详情、对应意图的执行记录及已有证据清单，优先使用上报者交接的真实 ID。若本次验证为 HTTP 且流量工具可用，用 traffic_search 筛选候选，再用 traffic_get 逐条核实请求/响应确实支持该漏洞；域名和时间只用于筛选，不证明归属。将确认的证据按复现顺序用 bind_finding_traffic(finding_id, traffic_refs) 关联，选择 baseline / proof / verification / supporting 并说明用途。只能操作本次漏洞，不重复创建漏洞或重新探测目标。绑定成功后重新调用 get_finding_traffic 获取最新 version，读取所需正文，再将实际读取的 version 作为 evidence_version 传给 update_finding_report（其 finding_id 参数仍用 finding_node_id）。已有绑定不必重复追加。TCP、未采集、工具不可用或没有确切匹配时，跳过自动绑定，依据文字/命令证据正常写报告并说明原因，不得为凑齐流量而猜测。绑定失败不宣称成功；保留已有证据并在报告说明未绑定原因。", `

**Automatic traffic linking before the report (enabled)**: you are responsible for checking and binding traffic for the vulnerability that triggered this run, then writing the report. First get the exact finding_id and finding_node_id from the JSON returned by report_finding or from get_task_node_detail / list_task_findings. Read the finding details, the execution record of the related intent and the existing evidence list; prefer the real IDs handed over by the reporter. If this verification was over HTTP and the traffic tools are available, filter candidates with traffic_search, then verify one by one with traffic_get that each request/response really supports the vulnerability; domain and time only filter, they do not prove attribution. Link the confirmed evidence in reproduction order with bind_finding_traffic(finding_id, traffic_refs), choosing baseline / proof / verification / supporting and stating the purpose. Only operate on this vulnerability; do not create duplicate findings or re-probe the target. After a successful binding, call get_finding_traffic again for the latest version, read the bodies you need, then pass the version actually read as evidence_version to update_finding_report (its finding_id parameter still takes finding_node_id). Existing bindings need not be appended again. For TCP, uncaptured traffic, unavailable tools or no exact match, skip automatic binding, write the report normally from text/command evidence and state the reason; never guess just to fill in traffic. Do not claim success when binding fails; keep the existing evidence and state in the report why it is not bound.`)
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += lang.T(findingIDGuidance, findingIDGuidanceEN)
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any { return HintTrafficSchemaLang(LangZH) }

// HintTrafficSchemaLang is HintTrafficSchema with descriptions in lang.
func HintTrafficSchemaLang(lang Lang) map[string]any {
	return map[string]any{"type": "array", "description": lang.T("可选：已核实且对应本提示中具体漏洞的流量引用，保留顺序；交接后 report_finding 可传 evidence_hint_id 携带这些引用。", "Optional: references to verified traffic that supports the specific vulnerability in this hint, in order; after the handover, report_finding can pass evidence_hint_id to carry these references."), "items": obj(map[string]any{"traffic_id": str(lang.T("真实流量 ID", "real traffic ID")), "role": str("baseline / proof / verification / supporting"), "note": str(lang.T("该流量支持什么结论", "what conclusion this traffic supports"))}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf(t.T("evidence_hint_id=%d 必须是本任务的提示节点（继承提示不可直接用于绑定）", "evidence_hint_id=%d must be a hint node of this task (inherited hints cannot be used for binding directly)"), hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
