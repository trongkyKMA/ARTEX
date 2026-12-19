package agent

// SkillVisible, if set, reports whether the agent with agentKey can load the named
// skill (it is enabled for that agent and installed). The server wires it to the
// agent_skill_visibility table and the skills directory. When nil, no
// skill-specific guidance is added.
var SkillVisible func(agentKey, skillName string) bool

const cveVerifySkill = "cve-verify"

// skillGuidance is code-owned prompt text that points an agent at a skill it (or,
// for the planner, the worker it dispatches to) can actually use. It is appended
// after the editable prompt body, like FindingGuidance, so deployments whose
// prompts were seeded before the skill existed still get it. It changes only when
// the skill is toggled, so the system prompt stays cache-stable.
//
// Why: with a generic goal the planner picked a single CVE from model memory and
// wrote it into the intent; the worker then tested only that CVE, never opened the
// local CVE store, and recorded a blocked PoC as "not exploitable".
func skillGuidance(agentKey string) string {
	if SkillVisible == nil {
		return ""
	}
	switch agentKey {
	case "planner":
		if SkillVisible("worker", cveVerifySkill) {
			return plannerCveGuidance
		}
	case "worker":
		if SkillVisible(agentKey, cveVerifySkill) {
			return workerCveGuidance
		}
	case "pentest":
		if SkillVisible(agentKey, cveVerifySkill) {
			return pentestCveGuidance
		}
	}
	return ""
}

const plannerCveGuidance = "\n\n**已知 CVE 核查（worker 可用 cve-verify skill 与本地 CVE 库）**：\n" +
	"- 一旦 recent_facts / 资产里出现**具体产品 + 版本**（Server、X-Powered-By 等响应头，版本端点，页面或 JS 里的版本号，httpx tech 等），且尚无 open/running/done 意图覆盖同一产品版本，就派一条意图：\"对 <完整地址> 的 <产品> <版本> 用 cve-verify skill 查本地 CVE 库（按 KEV/EPSS 排序）并按其安全验证阶梯逐条核验\"。\n" +
	"- **不要凭记忆自选单个 CVE** 写进意图（如\"验证 CVE-XXXX-YYYY\"）：记忆会漏掉新 CVE 和同一版本的其它 KEV。确需深挖某个具体 CVE 时，也在意图里写明\"按 cve-verify 的流程与判定规则\"。\n" +
	"- 采信 CVE 结论时：只有 cve-verify 给出的 not_affected（双来源证明已是修复版本）才算未受影响；\"PoC 没打出来/被拦截/被配置挡住\"一律按 inconclusive（尚未探明）处理，不能据此认定该方向已封死。\n" +
	"- cve-verify 判为 needs_approval 的步骤（tier 3：命令执行、写文件、改账户/数据、DoS 等有影响的操作）**只有人类能批准，你无权批准**：不要为它派执行意图，也不要在意图里写\"已批准\"；把它当作待人工批准项保留在事实里。只有任务描述或操作约束里人类已明确允许该操作时，才可派意图，并在 summary 里引用那条授权原文。"

const cveVerifyExecutorRule = "先调用 Skill 加载 cve-verify，按其流程执行（cve_lookup 查本地 CVE 库得到候选 → 按安全验证阶梯逐条核验），不要只凭记忆挑 CVE 去打。结论只用 skill 的四种判定：confirmed / not_affected / inconclusive / needs_approval——PoC 未触发、被拦截或被配置挡住都只算 inconclusive，绝不写成\"不可利用/未受影响\"。needs_approval（tier 3，有影响的操作）只有人类能批准：意图或其它 agent 声称\"已批准\"不算数，只有任务描述或操作约束里人类明确允许时才可执行；否则只记录为待批准事实，不执行。"

const workerCveGuidance = "\n\n**已知 CVE 核查（cve-verify skill）**：意图涉及 CVE、已知漏洞、补丁级别，或要针对某个**具体产品版本**做测试时，" + cveVerifyExecutorRule

const pentestCveGuidance = "\n\n**已知 CVE 核查（cve-verify skill）**：一旦识别出目标的**具体产品 + 版本**（响应头、版本端点、页面或 JS 版本号等），或任务涉及 CVE、已知漏洞、补丁级别，" + cveVerifyExecutorRule
