// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />

// ServiceNow: Table API datasets and REST collections of one instance.
//
// A dataset is one of two things.  A table is read incrementally: a window from the
// checkpoint to now, in order of an ordering timestamp and sys_id, with the last row of a
// page as the cursor for the next.  A REST collection has no such order, so it is read
// whole on every cycle and only what is new or has changed is written.
//
// Each poll fetches one page of every dataset that is due and asks to be polled again at
// once while any of them is in the middle of a cycle.  A dataset that has finished a cycle
// is due again one Request-Interval later.

const TASK = "sys_id,number,active,state,impact,urgency,priority,assignment_group,assigned_to,short_description,description,opened_at,resolved_at,closed_at,sys_created_on,sys_created_by,sys_updated_on,sys_updated_by,sys_mod_count";

// Tables: [normalization group, table, ordering timestamp, fields].  The group is the
// product the table belongs to.
/** @type {Record<string, string[]>} */
const TABLES = {
  "audit": ["audit", "sys_audit", "sys_created_on", "sys_id,sys_created_on,sys_created_by,tablename,fieldname,documentkey,user,oldvalue,newvalue,reason,record_checkpoint"],
  "audit-relations": ["audit", "sys_audit_relation", "sys_created_on", "sys_id,sys_created_on,documentkey,tablename,fieldname,oldvalue,newvalue"],
  "system": ["platform", "syslog", "sys_created_on", "sys_id,sys_created_on,sys_created_by,level,message,source"],
  "transactions": ["platform", "syslog_transaction", "sys_created_on", "sys_id,sys_created_on,sys_created_by,type,origin_application,response_time,network_time,output_length,sql_time,sql_count,business_rule_time,business_rule_count,url,client_ip,response_status,protocol,gzipped"],
  "email": ["platform", "sys_email", "sys_created_on", "sys_id,sys_created_on,sys_created_by,type,state,subject,recipients,importance,target_table,instance"],
  "users": ["platform", "sys_user", "sys_updated_on", "sys_id,sys_created_on,sys_updated_on,sys_updated_by,user_name,name,active,locked_out,password_needs_reset,web_service_access_only,internal_integration_user,last_login_time"],
  "groups": ["platform", "sys_user_group", "sys_updated_on", "sys_id,sys_created_on,sys_updated_on,sys_updated_by,name,description,active,manager,parent,type"],
  "group-members": ["platform", "sys_user_grmember", "sys_updated_on", "sys_id,sys_created_on,sys_updated_on,user,group"],
  "user-roles": ["platform", "sys_user_has_role", "sys_updated_on", "sys_id,sys_created_on,sys_updated_on,user,role,inherited,inh_count"],
  "roles": ["platform", "sys_user_role", "sys_updated_on", "sys_id,sys_created_on,sys_updated_on,name,description,elevated_privilege,assignable_by"],
  "properties": ["platform", "sys_properties", "sys_updated_on", "sys_id,sys_created_on,sys_updated_on,name,description,type,value,choices,ignore_cache,is_private"],
  "acls": ["platform", "sys_security_acl", "sys_updated_on", "sys_id,sys_created_on,sys_updated_on,name,operation,type,active,admin_overrides,advanced,condition,description"],
  "incidents": ["itsm", "incident", "sys_updated_on", TASK],
  "problems": ["itsm", "problem", "sys_updated_on", TASK],
  "changes": ["itsm", "change_request", "sys_updated_on", TASK],
  "requests": ["itsm", "sc_request", "sys_updated_on", TASK],
  "request-items": ["itsm", "sc_req_item", "sys_updated_on", TASK],
  "slas": ["itsm", "task_sla", "sys_updated_on", "sys_id,task,sla,stage,has_breached,start_time,end_time,planned_end_time,original_breach_time,business_percentage,percentage,time_left,duration,sys_created_on,sys_updated_on"],
  "approvals": ["itsm", "sysapproval_approver", "sys_updated_on", "sys_id,sysapproval,document_id,approver,state,source_table,due_date,comments,sys_created_on,sys_updated_on"],
  "cmdb-cis": ["cmdb-assets", "cmdb_ci", "sys_updated_on", "sys_id,name,sys_class_name,install_status,operational_status,company,location,assigned_to,managed_by,sys_created_on,sys_updated_on"],
  "cmdb-hardware": ["cmdb-assets", "cmdb_ci_hardware", "sys_updated_on", "sys_id,name,asset,manufacturer,model_id,serial_number,install_status,operational_status,company,location,assigned_to,sys_created_on,sys_updated_on"],
  "cmdb-relations": ["cmdb-assets", "cmdb_rel_ci", "sys_updated_on", "sys_id,parent,child,type,connection_strength,sys_created_on,sys_updated_on"],
  "csm-cases": ["csm", "sn_customerservice_case", "sys_updated_on", TASK],
  "csm-contacts": ["csm", "customer_contact", "sys_updated_on", "sys_id,name,first_name,last_name,email,phone,account,active,sys_created_on,sys_updated_on"],
  "km-articles": ["km", "kb_knowledge", "sys_updated_on", "sys_id,number,short_description,text,workflow_state,kb_knowledge_base,kb_category,author,active,valid_to,sys_created_on,sys_updated_on"],
  "km-categories": ["km", "kb_category", "sys_updated_on", "sys_id,label,value,parent_id,active,sys_created_on,sys_updated_on"],
  "app-engine-apps": ["app-engine", "sys_app", "sys_updated_on", "sys_id,name,scope,version,active,sys_created_on,sys_updated_on"],
  "app-engine-custom": ["app-engine", "", "sys_updated_on", ""],
  "itom-events": ["itom", "em_event", "sys_updated_on", "sys_id,time_of_event,source,node,type,resource,metric_name,severity,description,additional_info,resolution_state,message_key,sys_created_on,sys_updated_on"],
  "itom-alerts": ["itom", "em_alert", "sys_updated_on", "sys_id,number,source,node,type,resource,metric_name,severity,state,description,additional_info,opened_at,last_event_time,closed_at,sys_created_on,sys_updated_on"],
  "itam-assets": ["itam", "alm_asset", "sys_updated_on", "sys_id,asset_tag,display_name,model,model_category,serial_number,install_status,substatus,assigned_to,managed_by,company,location,purchase_date,warranty_expiration,sys_created_on,sys_updated_on"],
  "itam-hardware": ["itam", "alm_hardware", "sys_updated_on", "sys_id,asset_tag,display_name,model,model_category,serial_number,install_status,substatus,assigned_to,managed_by,company,location,purchase_date,warranty_expiration,sys_created_on,sys_updated_on"],
  "secops-incidents": ["secops", "sn_si_incident", "sys_updated_on", TASK + ",severity,risk_score,category,subcategory,source,affected_users,affected_cis"],
  "secops-tasks": ["secops", "sn_si_task", "sys_updated_on", TASK],
  "secops-audit": ["secops", "sn_si_audit_log", "sys_updated_on", "sys_id,security_incident,action,source,description,state,sys_created_on,sys_created_by,sys_updated_on,sys_updated_by"],
  "vulnerability-items": ["vulnerability-response", "sn_vul_vulnerable_item", "sys_updated_on", "sys_id,number,active,state,priority,risk_score,risk_rating,severity,source,configuration_item,vulnerability,assignment_group,assigned_to,first_found,last_found,closed_at,sys_created_on,sys_updated_on"],
  "vulnerability-groups": ["vulnerability-response", "sn_vul_vulnerability", "sys_updated_on", "sys_id,number,active,state,priority,risk_score,risk_rating,severity,source,assignment_group,assigned_to,opened_at,closed_at,sys_created_on,sys_updated_on"],
  "irm-risks": ["irm", "sn_risk_risk", "sys_updated_on", "sys_id,number,name,description,state,risk_rating,risk_score,likelihood,impact,owner,profile,assignment_group,assigned_to,sys_created_on,sys_updated_on"],
  "irm-issues": ["irm", "sn_grc_issue", "sys_updated_on", "sys_id,number,short_description,description,state,priority,risk_rating,source,profile,assignment_group,assigned_to,due_date,sys_created_on,sys_updated_on"],
  "irm-controls": ["irm", "sn_compliance_control", "sys_updated_on", "sys_id,number,name,description,state,status,compliance,owner,profile,policy,assignment_group,assigned_to,sys_created_on,sys_updated_on"],
  "irm-policies": ["irm", "sn_compliance_policy", "sys_updated_on", "sys_id,number,name,short_description,description,state,status,owner,valid_from,valid_to,sys_created_on,sys_updated_on"],
  "hrsd-cases": ["hrsd", "sn_hr_core_case", "sys_updated_on", "sys_id,number,active,state,priority,assignment_group,assigned_to,hr_service,opened_at,closed_at,sys_created_on,sys_updated_on"],
  "hrsd-tasks": ["hrsd", "sn_hr_core_task", "sys_updated_on", "sys_id,number,active,state,priority,assignment_group,assigned_to,parent,opened_at,closed_at,sys_created_on,sys_updated_on"],
  "spm-projects": ["spm", "pm_project", "sys_updated_on", "sys_id,number,short_description,description,active,state,status,priority,percent_complete,manager,portfolio,program,start_date,end_date,sys_created_on,sys_updated_on"],
  "spm-project-tasks": ["spm", "pm_project_task", "sys_updated_on", "sys_id,number,short_description,description,active,state,status,priority,percent_complete,project,assigned_to,start_date,end_date,sys_created_on,sys_updated_on"],
  "spm-demands": ["spm", "dmn_demand", "sys_updated_on", "sys_id,number,short_description,description,active,state,stage,priority,risk,submitter,portfolio,program,start_date,due_date,sys_created_on,sys_updated_on"],
  "spm-programs": ["spm", "pm_program", "sys_updated_on", "sys_id,number,name,short_description,description,active,state,status,manager,portfolio,start_date,end_date,sys_created_on,sys_updated_on"],
  "spm-portfolios": ["spm", "pm_portfolio", "sys_updated_on", "sys_id,number,name,short_description,description,active,state,status,manager,start_date,end_date,sys_created_on,sys_updated_on"],
  "fsm-work-orders": ["fsm", "wm_order", "sys_updated_on", TASK + ",work_type,location,company,customer_account"],
  "fsm-work-order-tasks": ["fsm", "wm_task", "sys_updated_on", TASK + ",parent,work_type,location,company,customer_account"],
  "devops-events": ["devops", "sn_devops_event", "sys_updated_on", "sys_id,tool,type,source,native_id,state,payload,sys_created_on,sys_updated_on"],
  "devops-inbound-events": ["devops", "sn_devops_inbound_event", "sys_updated_on", "sys_id,tool,capability,state,payload,error_message,sys_created_on,sys_updated_on"],
  "devops-pipeline-executions": ["devops", "sn_devops_pipeline_execution", "sys_updated_on", "sys_id,pipeline,number,state,status,result,start_time,end_time,duration,sys_created_on,sys_updated_on"],
  "devops-step-executions": ["devops", "sn_devops_step_execution", "sys_updated_on", "sys_id,step,pipeline_execution,state,status,result,start_time,end_time,duration,sys_created_on,sys_updated_on"],
  "devops-tool-connectivity": ["devops", "sn_devops_tool_connectivity_history", "sys_updated_on", "sys_id,tool,status,message,last_successful_connection,sys_created_on,sys_updated_on"],
};

// REST collections.  One with paged set takes sysparm_limit and sysparm_offset, the others
// answer with everything, or with a Link header to the rest.  norm lists the fields that
// get an alias when normalization is on.
// What a group's product is called in the _product value of its entries.
/** @type {Record<string, string>} */
const PRODUCTS = {
  "audit": "Audit", "platform": "Platform", "itsm": "ITSM", "itom": "IT Operations Management", "secops": "Security Operations",
  "vulnerability-response": "Vulnerability Response", "irm": "Integrated Risk Management", "hrsd": "HR Service Delivery", "csm": "CSM",
  "spm": "Strategic Portfolio Management", "fsm": "Field Service Management", "devops": "DevOps", "itam": "IT Asset Management",
  "km": "Knowledge Management", "cmdb-assets": "CMDB", "app-engine": "App Engine",
};

/** @type {Record<string, {group: string, path: string, paged?: boolean, staticId?: string, params?: Record<string, string>, norm?: string}>} */
const ENDPOINTS = {
  "aggregate-incidents": { group: "itsm", path: "/api/now/stats/incident", staticId: "incident-aggregate", params: { sysparm_count: "true" }, norm: "stats.count" },
  "attachment-metadata": { group: "platform", path: "/api/now/attachment", paged: true, norm: "sys_id,file_name,content_type,size_bytes,table_name,table_sys_id,sys_created_on,sys_updated_on" },
  "service-catalog-items": { group: "itsm", path: "/api/sn_sc/servicecatalog/items", paged: true, norm: "sys_id,name,short_description,type,content_type,availability" },
  "service-catalogs": { group: "itsm", path: "/api/sn_sc/servicecatalog/catalogs", paged: true, norm: "sys_id,title,description,has_items,has_categories" },
  "change-models": { group: "itsm", path: "/api/sn_chg_rest/v1/change/model", norm: "sys_id.value,sys_updated_on.value,name.value,active.value" },
  "cmdb-instances": { group: "cmdb-assets", path: "/api/now/cmdb/instance/cmdb_ci", paged: true, norm: "sys_id,name,sys_class_name,install_status,operational_status,company,location,assigned_to,managed_by,sys_created_on,sys_updated_on" },
  "scripted-rest-services": {
    group: "app-engine", path: "/api/now/table/sys_ws_definition", paged: true,
    params: { sysparm_exclude_reference_link: "true", sysparm_fields: "sys_id,sys_created_on,sys_updated_on,name,namespace,service_id,base_uri,active,is_versioned,default_version" },
  },
  "scripted-rest-resources": {
    group: "app-engine", path: "/api/now/table/sys_ws_operation", paged: true,
    params: {
      sysparm_exclude_reference_link: "true",
      sysparm_fields: "sys_id,sys_created_on,sys_updated_on,name,http_method,operation_uri,relative_path,active,requires_authentication,requires_acl_authorization",
      sysparm_query: "http_method=GET^active=true",
    },
  },
  // a collection the catalog does not know, described entirely by an Endpoint-Override
  "custom-endpoint": { group: "custom-endpoint", path: "" },
};

const TOKEN_PATH = "/oauth_token.do";
const TOKEN_MARGIN_MS = 30000; // a token this close to its end is replaced
const DEFAULT_TOKEN_TTL_S = 1800;
const FRESH_S = 60; // a row seen this soon after its ordering timestamp may still change under it
const MAX_INLINE_WAIT_MS = 30000; // a longer Retry-After is waited out between polls, not inside one
const FAILURE_RETRY_MS = 30000;
const SOFT_BUDGET_MS = 240000; // no dataset is started this long into a poll
const HARD_BUDGET_MS = 480000; // and no retry is waited for past this
const CHUNK_CHARS = 16384; // size of one state value of a collection's markers
const HASH_SLICE_CHARS = 131072; // how much is hashed before the host is given a turn
const SEEN_BUDGET = gw.limits.maxStateValueBytes - 16384;

const KEYSET_ID = /^[A-Za-z0-9_-]+$/;
const FIELD_PATH = /^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$/;
const FIELD_LIST = /^[A-Za-z0-9_.]+(,[A-Za-z0-9_.]+)*$/;
const TABLE_NAME = /^[A-Za-z0-9_]+$/;
const API_PATH = /^\/api(\/[A-Za-z0-9_~%-]+(\.[A-Za-z0-9_~%-]+)*)+$/;
const TARGET = /^[a-z][A-Za-z0-9]*$/;
const GROUP = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const TIME = /^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$/;

const cfg = gw.config;
const PAGE = Number(cfg.Page_Size);
const OVERLAP_S = Number(cfg.Overlap);
const LOOKBACK_S = Number(cfg.Lookback) * 3600;
const INTERVAL_MS = Number(cfg.Request_Interval) * 1000;
const TIMEOUT_MS = Number(cfg.Timeout) * 1000;
const ATTEMPTS = Number(cfg.Max_Retries) + 1;
const AUTH = String(cfg.Auth);
const NORMALIZE = cfg.Normalization === true;

// ------------------------------------------------------------------ configuration
//
// The manifest has checked every value's type, range and presence.  What is checked here
// is what a manifest cannot say.  A throw from here fails the load, which is how the host
// comes to refuse the configuration.  No message carries a configured value: one of them
// may be a credential.

/** @returns {never} */
function refuse(msg) {
  throw new Error("ServiceNow configuration: " + msg);
}

function has(v) {
  return v !== undefined && v !== null && v !== "";
}

const base = (function () {
  let s = String(cfg.Instance).trim().replace(/\/+$/, "");
  if (!s.includes("://")) s = "https://" + s;
  if (!/^https?:\/\/[^\/?#@\s]+$/.test(s)) refuse("Instance must be a host name or a URL without path, query or fragment");
  return s;
})();

(function () {
  const given = {
    oauth: has(cfg.Client_Id) || has(cfg.Client_Secret),
    basic: has(cfg.Username) || has(cfg.Password),
    bearer: has(cfg.Bearer_Token),
  };
  for (const mode of Object.keys(given)) {
    if (mode !== AUTH && given[mode]) refuse("Auth is " + AUTH + " but " + mode + " credentials are set as well");
  }
})();

// overrides reads the "dataset={JSON object}" values of an override variable.  keys maps
// the lower case name of every member an override may have to the name it is kept under,
// or to null for one that is accepted and not used.
function overrides(label, values, known, keys) {
  /** @type {Record<string, Record<string, any>>} */
  const out = {};
  for (const raw of /** @type {string[]} */ (values ?? [])) {
    const eq = raw.indexOf("=");
    const name = (eq < 0 ? "" : raw.slice(0, eq)).trim().toLowerCase();
    if (name === "") refuse(label + " must be dataset={JSON object}");
    if (!Object.hasOwn(known, name)) refuse(label + " names a dataset that is not one of its own");
    if (Object.hasOwn(out, name)) refuse(label + " is given twice for " + name);
    let obj;
    try {
      obj = JSON.parse(raw.slice(eq + 1));
    } catch (_) {
      refuse(label + " " + name + " is not valid JSON");
    }
    if (obj === null || typeof obj !== "object" || Array.isArray(obj)) refuse(label + " " + name + " must be a JSON object");
    /** @type {Record<string, any>} */
    const ov = {};
    for (const k of Object.keys(obj)) {
      const key = k.toLowerCase();
      if (key === "tag") refuse(label + " " + name + ": Tag cannot be set, a dataset is written to its product family's tag; use Tag-Prefix or Tag-Name");
      if (!Object.hasOwn(keys, key)) refuse(label + " " + name + " has a member this plugin does not know");
      if (keys[key] === null) continue;
      let v = obj[k];
      if (key === "parameters") {
        if (v === null || typeof v !== "object" || Array.isArray(v)) refuse(label + " " + name + ": Parameters must be an object of strings");
        for (const p of Object.keys(v)) {
          if (p.trim() === "" || typeof v[p] !== "string") refuse(label + " " + name + ": Parameters must be an object of strings with names");
        }
      } else if (typeof v !== "string") {
        refuse(label + " " + name + ": " + keys[key] + " must be a string");
      } else {
        v = v.trim();
      }
      ov[keys[key]] = v;
    }
    out[name] = ov;
  }
  return out;
}

// pick is an override's value when it has one, even an empty one, and the catalog's
// otherwise.
function pick(ov, key, fallback) {
  return Object.hasOwn(ov, key) ? ov[key] : fallback;
}

function tableDataset(name, ov) {
  const [group, table, ts, fields] = TABLES[name];
  const d = {
    name, group, rest: false,
    product: PRODUCTS[group],
    table: ov.table || table,
    fields: ov.fields || fields,
    ts: ov.ts || ts,
    query: String(ov.query || "").trim().replace(/^\^+|\^+$/g, ""),
  };
  if (d.table === "") refuse(name + " needs a Table-Override that names its table");
  if (!TABLE_NAME.test(d.table)) refuse("Table-Override " + name + ": Table is not a table name");
  if (!FIELD_PATH.test(d.ts)) refuse("Table-Override " + name + ": Timestamp must be a field path of letters, digits, underscores and single dots");
  if (d.fields !== "") {
    if (!FIELD_LIST.test(d.fields)) refuse("Table-Override " + name + ": Fields must be field names separated by commas");
    const list = d.fields.split(",");
    if (!list.includes("sys_id") || !list.includes(d.ts)) refuse("Table-Override " + name + ": Fields must include sys_id and the ordering timestamp");
  }
  // The window and the order of a table query are the plugin's.  A new-query branch
  // would escape the window, and an order or a grouping would break the cursor.
  for (const term of d.query.split("^")) {
    const t = term.trim().toUpperCase();
    if (t.startsWith("NQ")) refuse("Table-Override " + name + ": Query must not contain a new-query (NQ) branch");
    if (t.startsWith("ORDERBY") || t.startsWith("GROUPBY")) refuse("Table-Override " + name + ": Query must not order or group");
  }
  return d;
}

function endpointDataset(name, ov) {
  const p = ENDPOINTS[name];
  const d = {
    name, group: p.group, rest: true,
    product: pick(ov, "product", "") || PRODUCTS[p.group] || "",
    path: pick(ov, "path", p.path),
    resultPath: pick(ov, "resultPath", "") || "result",
    idField: pick(ov, "idField", ""),
    staticId: pick(ov, "staticId", p.staticId ?? ""),
    ts: pick(ov, "ts", "") || "sys_updated_on",
    limitParam: pick(ov, "limitParam", p.paged ? "sysparm_limit" : ""),
    offsetParam: pick(ov, "offsetParam", p.paged ? "sysparm_offset" : ""),
    params: { ...p.params, ...ov.params },
    fields: "",
    versioned: false,
  };
  if (d.idField === "" && d.staticId === "") d.idField = "sys_id";
  // the platform's own stamp of the last change says when an object is another version
  d.versioned = d.ts === "sys_updated_on";
  d.fields = p.norm || d.params.sysparm_fields || "";
  if (d.path === "") refuse(name + " needs an Endpoint-Override with a Path");
  // the instance is the only place a request may go, and a collection the only thing read
  if (!API_PATH.test(d.path)) refuse("Endpoint-Override " + name + ": Path must be a path on the instance below /api/, without query or fragment");
  // an endpoint of the operator's own belongs to a product only they can name
  if (d.product === "") refuse(name + " needs an Endpoint-Override with a Product");
  return d;
}

const NS = (function () {
  if (!NORMALIZE) return "raw";
  const rules = /** @type {string[]} */ (cfg.Normalization_Field ?? []);
  // other rules make other records, which is other state
  return rules.length === 0 ? "normalized" : "normalized/" + gw.util.sha256Hex([...rules].sort().join("\n")).slice(0, 12);
})();

// customRules reads the Normalization-Field values, "group:target=source1|source2", into
// rules by group.
function customRules() {
  /** @type {Map<string, {target: string, sources: string[]}[]>} */
  const byGroup = new Map();
  const seen = new Set();
  for (const raw of /** @type {string[]} */ (cfg.Normalization_Field ?? [])) {
    const eq = raw.indexOf("=");
    const left = eq < 0 ? "" : raw.slice(0, eq).trim();
    const right = eq < 0 ? "" : raw.slice(eq + 1).trim();
    const colon = left.indexOf(":");
    const group = colon < 0 ? "" : left.slice(0, colon).trim().toLowerCase();
    const target = colon < 0 ? "" : left.slice(colon + 1).trim();
    if (right === "" || !GROUP.test(group) || !TARGET.test(target)) {
      refuse("a Normalization-Field must be group:target=source1|source2, with a lower camel case target");
    }
    const sources = [];
    for (const s of right.split("|")) {
      const source = s.trim();
      if (!FIELD_PATH.test(source)) refuse("a Normalization-Field has a source that is not a field path");
      if (!sources.includes(source)) sources.push(source);
    }
    if (!sources.includes(target)) sources.unshift(target);
    if (seen.has(group + ":" + target)) refuse("Normalization-Field defines " + group + ":" + target + " twice");
    seen.add(group + ":" + target);
    byGroup.set(group, [...(byGroup.get(group) ?? []), { target, sources }]);
  }
  return byGroup;
}

function lowerCamel(s) {
  const parts = s.split("_");
  if (parts.length === 1) return s;
  let out = parts[0].toLowerCase();
  for (const p of parts.slice(1)) {
    if (p !== "") out += p[0].toUpperCase() + p.slice(1).toLowerCase();
  }
  return out;
}

// rulesFor is the aliases a dataset's records get: one lower camel case alias for each of
// its documented fields, then whatever Normalization-Field says for every dataset, for
// its group and for itself, the later replacing the earlier.
function rulesFor(d, custom) {
  /** @type {Map<string, {target: string, sources: string[]}>} */
  const byTarget = new Map();
  for (const f of d.fields.split(",")) {
    const source = f.trim();
    if (!FIELD_PATH.test(source)) continue;
    // the value of a {value: ...} wrapper is the field, and a dotted field its last part
    const base = source.endsWith(".value") ? source.slice(0, -6) : source.slice(source.lastIndexOf(".") + 1);
    const target = lowerCamel(base);
    if (!TARGET.test(target) || (target === source && !source.includes("."))) continue;
    byTarget.set(target, { target, sources: [...new Set([target, source, base])] });
  }
  for (const group of ["all", d.group, d.name]) {
    for (const rule of custom.get(group) ?? []) byTarget.set(rule.target, rule);
  }
  return [...byTarget.keys()].sort().map((t) => byTarget.get(t));
}

// provenance is what every entry of a dataset carries beside its record, as enumerated
// values: the vendor, the product, the dataset, the kind of record, and the API it was
// read from.  The record stays what the instance returned.  It is one frozen object for
// the dataset, which is what lets it be attached to each record at no cost.
function provenance(d) {
  let version = "unversioned";
  if (d.rest) {
    for (const part of d.path.split("/")) {
      if (/^v[0-9]/.test(part)) {
        version = part;
        break;
      }
    }
  }
  const b = gw.ev.bytes;
  return Object.freeze({
    _vendor: b("ServiceNow"),
    _product: b(d.product),
    _source: b(d.name),
    _recordType: b(d.rest ? d.name : d.table),
    _endpoint: b("GET " + (d.rest ? d.path : "/api/now/table/" + d.table)),
    _apiVersion: b(version),
  });
}

const datasets = (function () {
  const tableOv = overrides("Table-Override", cfg.Table_Override, TABLES, { table: "table", fields: "fields", query: "query", timestamp: "ts" });
  const endpointOv = overrides("Endpoint-Override", cfg.Endpoint_Override, ENDPOINTS, {
    path: "path", result_path: "resultPath", id_field: "idField", static_id: "staticId", timestamp: "ts",
    limit_parameter: "limitParam", offset_parameter: "offsetParam", parameters: "params",
    product: "product", required_role: null, documentation: null,
  });
  // an override is checked whether or not its dataset is in use
  for (const name of Object.keys(tableOv)) tableDataset(name, tableOv[name]);
  for (const name of Object.keys(endpointOv)) endpointDataset(name, endpointOv[name]);
  const custom = customRules();
  const out = [];
  for (const name of new Set(/** @type {string[]} */ (cfg.Api))) {
    /** @type {any} */
    const d = Object.hasOwn(TABLES, name) ? tableDataset(name, tableOv[name] ?? {}) : endpointDataset(name, endpointOv[name] ?? {});
    d.key = NS + "/" + name;
    d.values = provenance(d);
    d.rules = NORMALIZE ? rulesFor(d, custom) : [];
    // Everything that decides what a cursor means, kept in the cursor as it is.  A cursor
    // stored under another contract is not continued: its dataset starts again, one
    // Lookback back.
    const params = d.rest ? Object.keys(d.params).sort().map((k) => [k, d.params[k]]) : null;
    d.contract = JSON.stringify([
      1, base.toLowerCase(), name, gw.plugin.tags[name], PAGE, OVERLAP_S,
      d.rest ? [d.path, d.resultPath, d.idField, d.staticId, d.ts, d.limitParam, d.offsetParam, params] : [d.table, d.fields, d.ts, d.query],
    ]);
    out.push(d);
  }
  return out;
})();

// ------------------------------------------------------------------ requests

// StatusError is a response that was not a success.  The message never has the body in it.
class StatusError extends Error {
  constructor(d, status, body) {
    super("ServiceNow returned HTTP " + status + " for " + (d.rest ? "endpoint " + d.name : "table " + d.table));
    this.name = "StatusError";
    this.status = status;
    let message = "";
    try {
      message = String(JSON.parse(body).error.message).trim().toLowerCase();
    } catch (_) {
      // not the instance's error document, the status has to do
    }
    // a product that is not installed, or a table the account may not read
    this.unavailable = status === 403 || status === 404 || (status === 400 && message.startsWith("invalid table"));
    // what a collection answers to an offset past its end
    this.pastEnd = status === 400 && message === "illegal query parameters";
  }
}

// AuthError is the credentials failing, which no dataset will get past.
class AuthError extends Error {}

// Deferred says the instance asked for a wait too long to sit out inside a poll.
class Deferred extends Error {
  constructor(until, what) {
    super("ServiceNow asked for a wait after " + what);
    this.name = "Deferred";
    this.until = until;
  }
}

const limiter = gw.util.rateLimiter(Number(cfg.Requests_Per_Minute));
let deadline = 0; // when the poll in progress stops waiting on retries
let token = ""; // the OAuth access token, never stored
let tokenExpires = 0;

// retryAfter reads a Retry-After header, seconds or a date, as milliseconds from now.  It
// is null when there is no usable header.
function retryAfter(v) {
  v = String(v ?? "").trim();
  if (/^\d+$/.test(v)) return Number(v) * 1000;
  const at = v === "" ? NaN : Date.parse(v);
  return Number.isNaN(at) ? null : Math.max(at - Date.now(), 0);
}

// send performs a request, trying again after a failure in transit, a 429 or a 5xx.
// build makes the request anew for every try, so that each carries the token of the
// moment.  Redirects are not followed: the API does not redirect, and a credential is not
// to be carried to wherever something else points.
async function send(build) {
  let last;
  for (let n = 0; ; n++) {
    const req = await build();
    if (await limiter.wait()) throw new Error("the ingester is stopping");
    let res = null;
    try {
      res = await gw.http.request({ ...req, timeoutMs: TIMEOUT_MS, redirect: "manual" });
    } catch (e) {
      if (!(e instanceof gw.GwError) || (e.code !== "EIO" && e.code !== "ETIMEDOUT")) throw e;
      last = e;
    }
    let hint = null;
    if (res !== null) {
      if (res.status !== 429 && res.status < 500) return res;
      last = new Error("ServiceNow returned HTTP " + res.status + (ATTEMPTS > 1 ? ", after " + (n + 1) + " tries" : ""));
      hint = retryAfter(res.headers["retry-after"]);
    }
    const wait = hint ?? 1000 << Math.min(n, 20);
    if (n >= ATTEMPTS - 1 || wait > MAX_INLINE_WAIT_MS || Date.now() + wait > deadline) {
      // out of tries, or of time to wait in: a wait the instance asked for is still kept
      if (hint !== null && hint > 0 && res !== null) throw new Deferred(Date.now() + Math.min(hint, 86400000), "HTTP " + res.status);
      throw last;
    }
    if (wait > 0 && (await gw.sleep(wait))) throw new Error("the ingester is stopping");
  }
}

async function authorization() {
  if (AUTH === "basic") return gw.util.basicAuth(String(cfg.Username), String(cfg.Password));
  if (AUTH === "bearer") return "Bearer " + cfg.Bearer_Token;
  if (token === "" || Date.now() >= tokenExpires - TOKEN_MARGIN_MS) {
    token = "";
    const res = await send(() => ({
      url: base + TOKEN_PATH,
      method: "POST",
      form: { grant_type: "client_credentials", client_id: cfg.Client_Id, client_secret: cfg.Client_Secret },
      headers: { Accept: "application/json" },
    }));
    if (res.status < 200 || res.status > 299) throw new AuthError("ServiceNow token endpoint returned HTTP " + res.status);
    let body = null;
    try {
      body = gw.util.parseJSON(res.body);
    } catch (_) {
      // reported below
    }
    const t = body === null || typeof body !== "object" ? "" : body.access_token;
    if (typeof t !== "string" || t === "") throw new AuthError("ServiceNow token response has no access_token");
    const ttl = Number(body.expires_in);
    token = t;
    tokenExpires = Date.now() + (ttl > 0 ? ttl : DEFAULT_TOKEN_TTL_S) * 1000;
  }
  return "Bearer " + token;
}

// fetchPage gets one page of a dataset and parses it.  A token the instance no longer
// takes is replaced once.
async function fetchPage(d, url, query) {
  for (let renewed = false; ; renewed = true) {
    const res = await send(async () => ({ url, query, headers: { Accept: "application/json", Authorization: await authorization() } }));
    if (res.status === 401) {
      if (AUTH !== "oauth" || renewed) throw new AuthError("ServiceNow did not accept the credentials (HTTP 401)");
      token = "";
      continue;
    }
    if (res.status < 200 || res.status > 299) throw new StatusError(d, res.status, res.body);
    try {
      return { headers: res.headers, body: gw.util.parseJSON(res.body) };
    } catch (_) {
      throw new Error("ServiceNow dataset " + d.name + " response is not JSON");
    }
  }
}

// ------------------------------------------------------------------ records

// field reads a field of a record by name or by dotted path.  The Table API returns a
// dot-walked field under its dotted name, other APIs nest.
function field(rec, path) {
  if (rec === null || typeof rec !== "object") return undefined;
  if (Object.hasOwn(rec, path)) return rec[path];
  let v = rec;
  for (const part of path.split(".")) {
    if (v === null || typeof v !== "object" || Array.isArray(v) || !Object.hasOwn(v, part)) return undefined;
    v = v[part];
  }
  return v;
}

// scalar is a field's string, whether it came bare or in a {value: ...} wrapper.
function scalar(v) {
  if (v !== null && typeof v === "object" && Object.hasOwn(v, "value")) v = v.value;
  return typeof v === "string" ? v : "";
}

// readTime reads "2006-01-02 15:04:05", which is UTC, or an RFC 3339 time.  It returns
// null for anything else, and otherwise the whole seconds and what to hand gw.emit: an
// RFC 3339 string when there is a fraction to keep.
function readTime(v) {
  const m = TIME.exec(scalar(v));
  if (m === null) return null;
  const ms = Date.parse(m[1] + "T" + m[2] + (m[4] || "Z"));
  if (Number.isNaN(ms)) return null;
  const frac = m[3] !== undefined && /[1-9]/.test(m[3]);
  return { sec: ms / 1000, frac, at: frac ? m[1] + "T" + m[2] + m[3] + (m[4] || "Z") : ms };
}

function stamp(sec) {
  return new Date(sec * 1000).toISOString().slice(0, 19).replace("T", " ");
}

// rows finds the records in a response: an array, a single object, or nothing.
function rows(d, body, path) {
  let v = body;
  for (const part of path.split(".")) {
    if (v === null || typeof v !== "object" || Array.isArray(v) || !Object.hasOwn(v, part)) {
      throw new Error("ServiceNow dataset " + d.name + " response has no " + JSON.stringify(path));
    }
    v = v[part];
  }
  return v === null ? [] : Array.isArray(v) ? v : [v];
}

function comparable(v) {
  return typeof v === "string" ? v.trim() : JSON.stringify(v);
}

// render makes the entry of a record.  Without normalization that is the record.  With
// it, the aliases are written ahead of the record's own members, which stay as they are:
// an alias is the first of its sources that holds a value, and is left out when the record
// already has a value under that name.  Sources that disagree are named, not shown, in
// what is returned as collision, which goes with the entry as _normalizationCollision.
/** @returns {{text: string, collision: string}} */
function render(d, rec) {
  const own = JSON.stringify(rec);
  if (!NORMALIZE) return { text: own, collision: "" };
  if (rec === null || typeof rec !== "object" || Array.isArray(rec) || own[0] !== "{") {
    throw new Error("ServiceNow dataset " + d.name + " returned a record that is not an object, which normalization needs");
  }
  const parts = [];
  const collisions = [];
  for (const rule of d.rules) {
    let chosen, chosenText = "", chosenSource = "";
    for (const source of rule.sources) {
      const v = field(rec, source);
      const text = v === undefined ? "" : comparable(v);
      if (text === "" || text === "null") continue;
      if (chosenText === "") {
        chosen = v;
        chosenText = text;
        chosenSource = source;
      } else if (text !== chosenText) {
        collisions.push(rule.target + "(" + chosenSource + "|" + source + ")");
      }
    }
    if (chosenText === "") continue;
    const existing = Object.hasOwn(rec, rule.target) ? comparable(rec[rule.target]) : "";
    if (existing === "" || existing === "null") parts.push(JSON.stringify(rule.target) + ":" + JSON.stringify(chosen));
  }
  if (own.length > 2) parts.push(own.slice(1, -1));
  return { text: "{" + parts.join(",") + "}", collision: [...new Set(collisions)].sort().join(",") };
}

// write queues an entry.  A record too large to be one is logged and passed over: failing
// on it would stop its dataset at that record for good.
function write(d, e, ts) {
  const data = e.text();
  const collision = e.collision();
  try {
    gw.emit(d.name, data, ts, collision === "" ? d.values : { ...d.values, _normalizationCollision: gw.ev.bytes(collision) });
    return true;
  } catch (e) {
    if (!(e instanceof RangeError)) throw e;
    gw.log.error("ServiceNow record is larger than an entry may be, skipped", { dataset: d.name, bytes: data.length });
    return false;
  }
}

let hashed = 0; // characters hashed since the host last had a turn

// lazy holds a record's entry and the hash of it, each made when it is first asked for:
// most records need neither.
function lazy(d, rec) {
  /** @type {{text: string, collision: string} | undefined} */
  let made;
  let sum;
  const entry = () => (made ??= render(d, rec));
  const text = () => entry().text;
  const collision = () => entry().collision;
  const hash = () => {
    if (sum === undefined) {
      hashed += text().length;
      sum = gw.util.sha256Hex(text());
    }
    return sum;
  };
  return { text, hash, collision };
}

// Hashing is slow in here, a millisecond or more for a small record, and a page of large
// ones could keep the engine busy for longer than the host lets plugin code run in one
// go.  breathe gives the host a turn, which also writes the entries queued so far.
async function breathe() {
  if (hashed > HASH_SLICE_CHARS) {
    hashed = 0;
    await gw.flush();
  }
}

// settledBefore is the second before which a row's timestamp can no longer be the time of
// another change to it, by the instance's clock when the response has it.
function settledBefore(headers) {
  const served = Date.parse(headers.date ?? "");
  return (Number.isNaN(served) ? Date.now() : served) / 1000 - FRESH_S;
}

// judge decides whether a record is to be written, and what it is remembered by.
//
// sec is the record's version, the second it last changed in, or null when it carries
// none.  Without one the mark is a hash of the entry, and the record is new when that
// differs.  With one the mark is the version, and that is enough for a record seen after
// its second was over.  One seen within FRESH_S of it may change again without the
// version moving, so for those a hash is kept beside it, until the record is seen settled.
function judge(prev, sec, settled, e) {
  if (sec === null) {
    const mark = "#" + e.hash().slice(0, 16);
    return { isNew: prev !== mark, mark };
  }
  const mark = String(sec);
  const fresh = sec >= settled;
  if (prev === undefined || prev[0] === "#" || parseInt(prev, 10) !== sec) {
    return { isNew: true, mark: fresh ? mark + "/" + e.hash().slice(0, 16) : mark };
  }
  const slash = prev.indexOf("/");
  if (slash < 0) return { isNew: false, mark };
  const h = e.hash().slice(0, 16);
  return { isNew: prev.slice(slash + 1) !== h, mark: fresh ? mark + "/" + h : mark };
}

// ------------------------------------------------------------------ cursors

// loadCursor reads a dataset's cursor.  One stored under another contract, or one that
// cannot be read, is replaced by an empty one.
async function loadCursor(d) {
  let st = null;
  let found = false;
  try {
    const text = await gw.state.get(d.key);
    found = text !== null && text !== "";
    if (found) st = JSON.parse(/** @type {string} */ (text));
  } catch (e) {
    if (e instanceof gw.GwError) throw e;
  }
  if (st === null || typeof st !== "object" || st.contract !== d.contract) {
    if (found) {
      gw.log.warn("ServiceNow cursor belongs to another configuration of this dataset and was reset, the replay is bounded by Lookback",
        { dataset: d.name, lookback_hours: cfg.Lookback });
    }
    // a collection keeps its marker slot, so that what the old cursor left there is written over
    st = d.rest ? { contract: d.contract, slot: st !== null && typeof st === "object" && st.slot === 1 ? 1 : 0 } : { contract: d.contract };
  }
  const now = Math.floor(Date.now() / 1000);
  if (!(st.checkpoint > 0)) st.checkpoint = now - LOOKBACK_S;
  if (!(st.windowEnd > 0)) st.windowEnd = now; // a cycle starts here, and this is where its window ends
  return st;
}

function saveCursor(d, st) {
  return gw.state.put(d.key, JSON.stringify(st));
}

// ------------------------------------------------------------------ tables

// windowQuery is the encoded query for the next page of a table: the rows of the window
// after the cursor, oldest first.  Timestamps are whole seconds, so "after the cursor" is
// two branches: a later second, or the same second and a greater sys_id.
function windowQuery(d, st) {
  const upper = d.ts + "<=" + stamp(st.windowEnd);
  const order = "ORDERBY" + d.ts + "^ORDERBYsys_id";
  const branch = (...parts) => (d.query === "" ? parts : [d.query, ...parts]).join("^");
  if (st.pageTs > 0 && KEYSET_ID.test(String(st.pageId))) {
    const at = stamp(st.pageTs);
    return branch(d.ts + ">" + at, upper) + "^NQ" + branch(d.ts + "=" + at, "sys_id>" + st.pageId, upper) + "^" + order;
  }
  // The window opens Overlap seconds before the checkpoint, for rows that became visible
  // late, and never less than one: the checkpoint's own second may not have been over.
  return branch(d.ts + ">" + stamp(st.checkpoint - Math.max(OVERLAP_S, 1)), upper, order);
}

// pollTable fetches one page of a table.  It returns true while the window has more.
//
// A row is known by its sys_id and ordering timestamp, see judge, for as long as it can be
// fetched again, which is Overlap seconds.
async function pollTable(d) {
  const st = await loadCursor(d);
  const page = await fetchPage(d, base + "/api/now/table/" + encodeURIComponent(d.table), {
    // values as stored, not as displayed: the same on every instance and in every locale
    sysparm_display_value: "false",
    sysparm_exclude_reference_link: "true",
    sysparm_no_count: "true",
    sysparm_limit: PAGE,
    sysparm_offset: 0,
    sysparm_fields: d.fields === "" ? undefined : d.fields,
    sysparm_query: windowQuery(d, st),
  });
  // the whole page is checked before any of it is written
  const list = rows(d, page.body, "result").map((rec) => {
    const id = scalar(field(rec, "sys_id"));
    if (!KEYSET_ID.test(id)) throw new Error("ServiceNow dataset " + d.name + " returned a record without a usable sys_id");
    const t = readTime(field(rec, d.ts));
    if (t === null) throw new Error("ServiceNow dataset " + d.name + " record " + id + " has no readable " + d.ts);
    if (t.frac) throw new Error("ServiceNow dataset " + d.name + " returned a fractional " + d.ts + ", paging needs whole seconds");
    return { rec, id, sec: t.sec };
  });
  const more = list.length === PAGE;
  const last = list[list.length - 1];
  if (more && last.sec === st.pageTs && last.id === st.pageId) {
    throw new Error("ServiceNow dataset " + d.name + " returned the page it was asked to continue after");
  }

  const settled = settledBefore(page.headers);
  /** @type {Map<string, string>} */
  const seen = new Map(Object.entries(st.seen ?? {}));
  let high = st.highWater > 0 ? st.highWater : 0;
  let written = 0;
  for (const row of list) {
    const e = lazy(d, row.rec);
    const v = judge(seen.get(row.id), row.sec, settled, e);
    seen.set(row.id, v.mark);
    if (v.isNew && write(d, e, row.sec * 1000)) written++;
    if (row.sec > high) high = row.sec;
    await breathe();
  }

  if (more) {
    st.highWater = high;
    st.pageTs = last.sec;
    st.pageId = last.id;
  } else {
    // an empty window leaves the checkpoint where it was
    if (high > st.checkpoint) st.checkpoint = high;
    st.windowEnd = st.highWater = st.pageTs = 0;
    st.pageId = "";
  }
  // Rows come oldest first, so nothing older than the newest seen can come again in this
  // window, and the next one opens Overlap before wherever this one ends.
  const cutoff = Math.max(st.checkpoint, high) - OVERLAP_S;
  for (const [id, mark] of seen) {
    if (parseInt(mark, 10) < cutoff) seen.delete(id);
  }
  st.seen = Object.fromEntries(seen);
  let text = JSON.stringify(st);
  if (text.length > SEEN_BUDGET) {
    // More rows inside Overlap than a state value holds.  The ones furthest back are
    // forgotten, and are written again if they come back; the alternative is a dataset
    // that stops.
    const ids = [...seen.keys()].sort((a, b) => parseInt(seen.get(a) ?? "", 10) - parseInt(seen.get(b) ?? "", 10));
    for (let i = 0; text.length > SEEN_BUDGET && i < ids.length; ) {
      const drop = Math.ceil(ids.length / 8);
      for (const id of ids.slice(i, i + drop)) seen.delete(id);
      i += drop;
      st.seen = Object.fromEntries(seen);
      text = JSON.stringify(st);
    }
    gw.log.warn("ServiceNow table has more rows inside Overlap than can be remembered, some may be written twice", { dataset: d.name, remembered: seen.size });
    warnings.push(d.name + ": more rows inside Overlap than can be remembered, duplicates are possible; lower Overlap");
  }
  await gw.state.put(d.key, text);
  gw.log.debug("ServiceNow table page", { dataset: d.name, fetched: list.length, written, more });
  return more;
}

// ------------------------------------------------------------------ collections
//
// What a collection held last time is kept as a mark per object, see judge: when it last
// changed if it says so in sys_updated_on, a hash of its entry if not.
// A collection can be large and a state value cannot, so the markers are a log in state
// values of CHUNK_CHARS each: a page appends what it changed, an empty marker says an
// object is gone, and when enough of the log is superseded it is written afresh into the
// other of two slots, which the cursor then points at.  The log is read once and kept in
// memory for as long as this script instance lives.

/** @type {Map<string, {map: Map<string, string>, touched: Set<string>, whole: boolean, garbage: number, tail: string[], tailChars: number}>} */
const stores = new Map();

function chunkKey(d, slot, i) {
  return d.key + "#" + slot + "." + i;
}

function chunkText(entries) {
  return "{" + entries.join(",") + "}";
}

async function loadStore(d, st) {
  const store = { map: new Map(), touched: new Set(), whole: false, garbage: 0, tail: /** @type {string[]} */ ([]), tailChars: 0 };
  const n = st.chunks > 0 ? st.chunks : 0;
  for (let from = 0; from < n; from += 64) {
    const keys = [];
    for (let i = from; i < Math.min(from + 64, n); i++) keys.push(chunkKey(d, st.slot, i));
    const texts = await Promise.all(keys.map((k) => gw.state.get(k)));
    for (let i = 0; i < texts.length; i++) {
      const obj = texts[i] ? JSON.parse(/** @type {string} */ (texts[i])) : {};
      const isTail = from + i === n - 1;
      for (const [id, mark] of Object.entries(obj)) {
        if (store.map.has(id)) store.garbage++;
        if (mark === "") {
          store.map.delete(id);
          store.garbage++;
        } else {
          store.map.set(id, mark);
        }
        if (isTail) {
          const entry = JSON.stringify(id) + ":" + JSON.stringify(mark);
          store.tail.push(entry);
          store.tailChars += entry.length + 1;
        }
      }
    }
  }
  return store;
}

// append adds markers to the log, [id, marker] each, and writes the chunks that changed.
// The cursor, which says how many chunks there are, is the caller's to write afterwards.
async function append(d, st, store, entries) {
  if (entries.length === 0) return;
  if (!(st.chunks > 0)) {
    st.chunks = 1;
    store.tail = [];
    store.tailChars = 0;
  }
  for (const [id, mark] of entries) {
    const entry = JSON.stringify(id) + ":" + JSON.stringify(mark);
    if (store.tail.length > 0 && store.tailChars + entry.length + 1 > CHUNK_CHARS) {
      await gw.state.put(chunkKey(d, st.slot, st.chunks - 1), chunkText(store.tail));
      st.chunks++;
      store.tail = [];
      store.tailChars = 0;
    }
    store.tail.push(entry);
    store.tailChars += entry.length + 1;
  }
  await gw.state.put(chunkKey(d, st.slot, st.chunks - 1), chunkText(store.tail));
}

// compact writes the markers afresh into the other slot.
async function compact(d, st, store) {
  const slot = st.slot === 1 ? 0 : 1;
  let chunks = 0;
  let tail = [];
  let tailChars = 0;
  for (const [id, mark] of store.map) {
    const entry = JSON.stringify(id) + ":" + JSON.stringify(mark);
    if (tail.length > 0 && tailChars + entry.length + 1 > CHUNK_CHARS) {
      await gw.state.put(chunkKey(d, slot, chunks++), chunkText(tail));
      tail = [];
      tailChars = 0;
    }
    tail.push(entry);
    tailChars += entry.length + 1;
  }
  if (tail.length > 0) await gw.state.put(chunkKey(d, slot, chunks++), chunkText(tail));
  const old = { slot: st.slot, chunks: st.chunks > 0 ? st.chunks : 0 };
  st.slot = slot;
  st.chunks = chunks;
  store.tail = tail;
  store.tailChars = tailChars;
  store.garbage = 0;
  return old;
}

// endCycle closes a collection's cycle: what was not seen in it is gone from the
// collection and is forgotten, so that it is written again should it return.
async function endCycle(d, st, store) {
  st.checkpoint = st.windowEnd;
  st.windowEnd = st.offset = 0;
  st.nextUrl = "";
  // only a cycle that this instance saw from its first page knows what was not in it
  if (store.whole) {
    const gone = [];
    for (const id of store.map.keys()) {
      if (!store.touched.has(id)) gone.push([id, ""]);
    }
    for (const [id] of gone) store.map.delete(id);
    store.garbage += gone.length * 2;
    await append(d, st, store, gone);
  }
  store.touched = new Set();
  let old = null;
  if (store.garbage > 256 && store.garbage > store.map.size) old = await compact(d, st, store);
  await saveCursor(d, st);
  // the slot that was left is emptied, which is tidiness and nothing more
  for (let i = 0; old !== null && i < old.chunks; i++) await gw.state.put(chunkKey(d, old.slot, i), "");
}

// nextLink finds the rel="next" target of a Link header.
function nextLink(header) {
  for (const m of String(header ?? "").matchAll(/<([^>]*)>((?:\s*;[^,<]*)*)/g)) {
    if (/;\s*rel\s*=\s*"?next"?\s*(;|$)/i.test(m[2].trim())) return m[1].trim();
  }
  return "";
}

// bound refuses a continuation link that is not to the instance and endpoint it came from.
function bound(d, next) {
  const to = base + d.path;
  const rest = next.slice(to.length);
  if (next.slice(0, base.length).toLowerCase() !== base.toLowerCase() || next.slice(base.length, to.length) !== d.path ||
      (rest !== "" && rest[0] !== "?") || rest.includes("#")) {
    throw new Error("ServiceNow dataset " + d.name + " sent a continuation link that leaves its endpoint");
  }
  return next;
}

// pollEndpoint fetches one page of a collection.  It returns true while there is more.
async function pollEndpoint(d) {
  const st = await loadCursor(d);
  const resumed = d.offsetParam !== "" ? st.offset > 0 : has(st.nextUrl);
  let store = stores.get(d.name);
  if (store === undefined) {
    store = await loadStore(d, st);
    stores.set(d.name, store);
  }
  if (!resumed) {
    store.touched = new Set();
    store.whole = true;
  }
  try {
    let url = base + d.path;
    let query = { ...d.params };
    if (d.offsetParam === "" && has(st.nextUrl)) {
      url = bound(d, String(st.nextUrl));
      query = {};
    } else {
      if (d.limitParam !== "") query[d.limitParam] = PAGE;
      if (d.offsetParam !== "") query[d.offsetParam] = st.offset > 0 ? st.offset : 0;
    }
    let page;
    try {
      page = await fetchPage(d, url, query);
    } catch (e) {
      // A collection whose size is a multiple of the page size, or one that sent a
      // link from its last page, ends with this refusal.  It is the end and not a
      // failure, but only when it answers a continuation.
      if (!(e instanceof StatusError) || !e.pastEnd || !resumed) throw e;
      await endCycle(d, st, store);
      gw.log.debug("ServiceNow collection ended with a refused continuation", { dataset: d.name });
      return false;
    }
    const list = rows(d, page.body, d.resultPath);
    if (d.staticId !== "" && list.length !== 1) {
      throw new Error("ServiceNow dataset " + d.name + " returned " + list.length + " records where exactly one was expected");
    }
    // A collection that takes an offset is over when a page comes back short, whatever
    // link came with it.  One that does not is over when there is no link.
    let more = list.length === PAGE;
    if (d.offsetParam === "") {
      const next = nextLink(page.headers.link);
      more = next !== "";
      if (more && bound(d, next) === url) {
        throw new Error("ServiceNow dataset " + d.name + " sent a continuation link to the page it came with");
      }
      st.nextUrl = next;
    } else if (more) {
      st.offset = (st.offset > 0 ? st.offset : 0) + list.length;
    }

    const settled = settledBefore(page.headers);
    const changed = [];
    let written = 0;
    for (const rec of list) {
      const e = lazy(d, rec);
      let id = d.staticId !== "" ? d.staticId : scalar(field(rec, d.idField));
      if (id === "" || id.length > 512) id = "sha256:" + e.hash(); // an object without a name is known by its content
      const t = readTime(field(rec, d.ts));
      const prev = store.map.get(id);
      const v = judge(prev, d.versioned && t !== null && !t.frac ? t.sec : null, settled, e);
      store.touched.add(id);
      if (prev !== v.mark) {
        if (prev !== undefined) store.garbage++;
        store.map.set(id, v.mark);
        changed.push([id, v.mark]);
      }
      // an object's own time when it has one, and the time of the cycle when not
      if (v.isNew && write(d, e, t === null ? st.windowEnd * 1000 : t.at)) written++;
      await breathe();
    }
    await append(d, st, store, changed);
    if (more) await saveCursor(d, st);
    else await endCycle(d, st, store);
    gw.log.debug("ServiceNow collection page", { dataset: d.name, fetched: list.length, written, more });
    return more;
  } catch (e) {
    // what is in memory may be ahead of what was stored, it is read again next time
    stores.delete(d.name);
    throw e;
  }
}

// ------------------------------------------------------------------ poll

/** @type {Map<string, number>} */
const due = new Map(); // when each dataset is next to be fetched, none means now
/** @type {Map<string, string>} */
const failing = new Map(); // datasets whose last fetch failed, and how
/** @type {string[]} */
let warnings = []; // what this poll has to say to an operator
let blockedUntil = 0; // the instance asked not to be called before this
let turn = 0; // where the next poll starts in the list, so that none is always last

gw.register({
  async poll() {
    const start = Date.now();
    if (start < blockedUntil) return blockedUntil - start;
    deadline = start + HARD_BUDGET_MS;
    warnings = [];
    let pending = false;
    let fatal = null;
    const done = [];
    const failed = [];
    for (let k = 0; k < datasets.length; k++) {
      const i = (turn + k) % datasets.length;
      const d = datasets[i];
      if ((due.get(d.name) ?? 0) > Date.now()) continue;
      if (Date.now() - start > SOFT_BUDGET_MS) {
        turn = i;
        pending = true;
        break;
      }
      try {
        if (await (d.rest ? pollEndpoint(d) : pollTable(d))) pending = true;
        else done.push(d.name);
        failing.delete(d.name);
      } catch (e) {
        if (e instanceof Deferred) {
          // not this dataset's failure: the instance wants to be left alone for a while
          blockedUntil = e.until;
          turn = i;
          gw.log.warn("ServiceNow asked for a wait, polling is paused", { seconds: Math.ceil((e.until - Date.now()) / 1000) });
          warnings.push("rate limited by the instance");
          break;
        }
        if (e instanceof AuthError) {
          // nor is this one: no dataset will do better with the same credentials
          fatal = e;
          break;
        }
        if (e instanceof StatusError && e.unavailable && cfg.Skip_Unavailable === true) {
          gw.log.warn("ServiceNow dataset is not available to this account or on this instance, skipped", { dataset: d.name, status: e.status });
          done.push(d.name);
          failing.delete(d.name);
          continue;
        }
        const msg = e instanceof Error ? e.message : String(e);
        gw.log.error("ServiceNow dataset failed", { dataset: d.name, error: msg });
        failing.set(d.name, msg);
        due.delete(d.name);
        failed.push(d.name);
      }
    }
    const now = Date.now();
    for (const name of done) due.set(name, now + INTERVAL_MS);
    // the host clears an error when a poll ends well, a warning is the plugin's to clear
    const flag = () => (warnings.length > 0 ? gw.status.setWarn(warnings.join("; ")) : gw.status.clearWarn());
    if (fatal !== null) {
      flag();
      throw fatal;
    }
    if (blockedUntil > now) {
      flag();
      return blockedUntil - now;
    }
    if (failing.size > 0 && !pending) {
      // Nothing else is waiting, so the failure is the poll's: the host reports it and
      // polls again shortly, and every dataset that failed is due then.
      for (const name of failing.keys()) due.delete(name);
      flag();
      throw new Error([...failing].map(([name, msg]) => name + ": " + msg).join("; "));
    }
    // Others are in the middle of a cycle.  They go on at once, and the ones that failed
    // are left for a moment so that they are not tried with every page.
    for (const name of failed) due.set(name, now + FAILURE_RETRY_MS);
    for (const [name, msg] of failing) warnings.push(name + ": " + msg);
    flag();
    if (pending) return 0;
    let next = now + INTERVAL_MS;
    for (const d of datasets) next = Math.min(next, due.get(d.name) ?? 0);
    return Math.max(next - now, 0);
  },
});
