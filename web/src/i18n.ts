const dictionary: Record<string, [string, string]> = {
  workspace: ["终端工作区", "Terminal workspace"],
  hosts: ["我的主机", "Hosts"],
  sessions: ["活跃会话", "Sessions"],
  files: ["文件管理", "Files"],
  jobs: ["任务中心", "Jobs"],
  tunnels: ["端口转发", "Port forwarding"],
  tunnelKind: ["转发类型", "Forward type"],
  listen: ["监听地址", "Listen address"],
  target: ["目标地址", "Target address"],
  tunnelScope: [
    "Local / Dynamic 监听在 GoSSH 网关；Remote 监听在 SSH 目标机。默认回环地址不会自动出现在手机或电脑本机。",
    "Local / Dynamic listeners are on the GoSSH gateway; Remote listeners are on the SSH target. Loopback ports do not automatically appear on your phone or computer.",
  ],
  publicListen: [
    "明确允许公网监听（还需服务器配置允许）",
    "Explicitly allow public listener (requires server configuration)",
  ],
  sourceCIDRs: [
    "允许访问的来源 IP / CIDR（逗号分隔）",
    "Allowed source IP / CIDR (comma-separated)",
  ],
  sourceCIDRsHelp: [
    "公网监听必须填写访问来源白名单；默认回环监听无需此项。",
    "Public listeners require a source allowlist; loopback listeners do not.",
  ],
  stop: ["停止", "Stop"],
  tools: ["工具列表", "Tool catalog"],
  snippets: ["命令片段", "Snippets"],
  mcp: ["MCP 管理", "MCP"],
  audit: ["审计记录", "Audit"],
  settings: ["设置", "Settings"],
  search: ["搜索主机、地址或标签", "Search hosts, addresses or tags"],
  searchShort: ["搜索主机", "Search hosts"],
  searchJobs: ["搜索任务", "Search jobs"],
  searchSnippets: ["搜索命令片段", "Search snippets"],
  appDetail: ["远程终端与文件管理", "Remote terminal & files"],
  menuLabel: ["主机与导航", "Hosts and navigation"],
  showLoginPassword: ["显示密码", "Show password"],
  hideLoginPassword: ["隐藏密码", "Hide password"],
  welcome: ["欢迎回来", "Welcome back"],
  loginPending: ["正在登录…", "Signing in…"],
  setupPending: ["正在初始化…", "Setting up…"],
  quickConnect: ["快速连接", "Quick connect"],
  chooseHost: ["选择主机", "Choose a host"],
  getStarted: ["添加第一台主机", "Add your first host"],
  startHint: ["保存 SSH 连接信息后，即可打开终端或管理文件。", "Save an SSH connection to open a terminal or manage files."],
  quickHint: ["选择主机打开新终端，收藏的主机会排在前面。", "Select a host to start a terminal. Favorites appear first."],
  browseHosts: ["全部主机", "All hosts"],
  newHost: ["添加主机", "Add host"],
  connect: ["连接", "Connect"],
  edit: ["编辑", "Edit"],
  duplicate: ["复制", "Duplicate"],
  delete: ["删除", "Delete"],
  save: ["保存", "Save"],
  cancel: ["取消", "Cancel"],
  close: ["关闭", "Close"],
  refresh: ["刷新", "Refresh"],
  name: ["名称", "Name"],
  address: ["主机地址", "Host address"],
  port: ["端口", "Port"],
  username: ["SSH 用户名", "SSH username"],
  password: ["密码", "Password"],
  privateKey: ["私钥", "Private key"],
  passphrase: ["私钥口令", "Key passphrase"],
  auth: ["认证方式", "Authentication"],
  group: ["分组", "Group"],
  tags: ["标签（逗号分隔）", "Tags (comma-separated)"],
  notes: ["备注", "Notes"],
  jump: [
    "跳板主机 ID（依次，逗号分隔）",
    "Jump host IDs (ordered, comma-separated)",
  ],
  favorite: ["收藏", "Favorite"],
  favorites: ["收藏主机", "Favorites"],
  all: ["全部", "All"],
  recent: ["最近使用", "Recent"],
  sort: ["排序", "Sort"],
  none: ["暂无", "None"],
  more: ["更多", "More"],
  language: ["语言", "Language"],
  languageReload: [
    "语言偏好已保存。当前有本地上传，请完成后刷新页面以应用。",
    "Language saved. Finish active local uploads, then refresh to apply it.",
  ],
  theme: ["主题", "Theme"],
  dark: ["深色", "Dark"],
  light: ["浅色", "Light"],
  system: ["跟随系统", "System"],
  revokeOtherDevices: ["退出其他设备", "Sign out other devices"],
  revokeOtherDevicesPrompt: [
    "其他浏览器的 GoSSH 网页登录会失效，本设备和 MCP 授权不受影响。",
    "Other browsers will be signed out of the GoSSH web app. This device and MCP authorization are unaffected.",
  ],
  otherDevicesRevoked: ["其他设备已退出", "Other devices signed out"],
  logout: ["退出登录", "Sign out"],
  login: ["登录", "Sign in"],
  setup: ["初始化管理员", "Initialize administrator"],
  setupToken: ["初始化令牌", "Setup token"],
  loginHint: [
    "你的 SSH 连接与后台任务将持续运行。",
    "Your SSH connections and background jobs stay running.",
  ],
  setupDisabled: [
    "请由安装 Agent 在服务器执行 gossh init 完成一次性初始化，再返回此页面。",
    "Ask the installer to run gossh init on the server, then return here.",
  ],
  passwordHint: [
    "至少 12 个字符，使用唯一的长密码。",
    "Use a unique password with at least 12 characters.",
  ],
  connecting: ["连接中", "Connecting"],
  connected: ["已连接", "Connected"],
  disconnected: ["未连接", "Disconnected"],
  failed: ["失败", "Failed"],
  observe: ["观察模式", "Observe mode"],
  takeover: ["接管输入", "Take control"],
  release: ["释放控制", "Release control"],
  interrupt: ["中断 Ctrl+C", "Interrupt Ctrl+C"],
  recover: ["恢复连接", "Recover"],
  terminate: ["结束远端 Shell", "Terminate shell"],
  hide: ["暂时隐藏终端（会话继续）", "Hide terminal (keep session)"],
  rename: ["重命名", "Rename"],
  splitH: ["水平分屏", "Split side by side"],
  splitV: ["垂直分屏", "Split stacked"],
  unsplit: ["取消分屏", "Single pane"],
  fullscreen: ["全屏", "Fullscreen"],
  history: ["搜索终端历史", "Search terminal history"],
  copy: ["复制", "Copy"],
  paste: ["粘贴", "Paste"],
  selection: ["触控选择", "Touch selection"],
  nativeTerminalInput: ["文字输入", "Type text"],
  nativeTerminalSend: ["送入终端", "Send to terminal"],
  nativeTerminalInputHint: [
    "直接输入异常时用这里。只送文字，不自动按回车。",
    "Use this if direct typing fails. It sends text without pressing Enter.",
  ],
  terminalEmpty: ["选择一台主机，开始工作", "Choose a host to start"],
  terminalEmptyDetail: [
    "会话保留在云端。关闭标签、浏览器或切换网络后，可从活跃会话中继续。",
    "Sessions stay in the gateway. Rejoin from Sessions after closing a tab, browser or switching networks.",
  ],
  newSession: ["新终端", "New terminal"],
  tmux: ["使用远端 tmux", "Use remote tmux"],
  tmuxHint: [
    "需要目标机已安装 tmux；不会自动安装。",
    "Requires tmux on the target. No remote installation is performed.",
  ],
  hidden: ["隐藏", "Hidden"],
  running: ["运行中", "Running"],
  succeeded: ["成功", "Succeeded"],
  cancelled: ["已取消", "Cancelled"],
  unknown: ["未知", "Unknown"],
  waiting_auth: ["待认证", "Awaiting authentication"],
  recoverable: ["可恢复", "Recoverable"],
  lost: ["原 Shell 已丢失", "Original shell lost"],
  waiting_recovery: ["待恢复", "Awaiting recovery"],
  reconnecting: ["重连中", "Reconnecting"],
  path: ["绝对路径", "Absolute path"],
  upload: ["上传", "Upload"],
  download: ["下载", "Download"],
  newFolder: ["新建目录", "New folder"],
  newFile: ["新建文件", "New file"],
  permissions: ["权限", "Permissions"],
  size: ["大小", "Size"],
  modified: ["修改时间", "Modified"],
  showHidden: ["显示隐藏文件", "Show hidden files"],
  filter: ["筛选当前页", "Filter this page"],
  previousPage: ["上一页", "Previous page"],
  nextPage: ["下一页", "Next page"],
  retryCommand: [
    "原命令和标准输入不在任务记录中保留。请明确重新输入要执行的命令。",
    "Commands and stdin are not retained in job records. Enter the command you intend to run again.",
  ],
  up: ["上一级", "Parent directory"],
  crossCopy: ["复制到另一侧", "Copy to other pane"],
  properties: ["属性", "Properties"],
  fileLimit: [
    "在线编辑最多 2 MiB。大文件请下载或分段读取。",
    "Online editing supports up to 2 MiB. Download or read ranges for larger files.",
  ],
  confirmDelete: [
    "删除后无法在这里撤销，是否继续？",
    "This cannot be undone here. Continue?",
  ],
  overwrite: ["覆盖已有文件", "Replace existing file"],
  uploadHint: [
    "上传在浏览器中读取本地文件；浏览器关闭会中断，可重新选择相同文件续传。",
    "Uploads read your local file in the browser. Closing it interrupts the upload; reselect the same file to resume.",
  ],
  transfer: ["文件传输", "Transfers"],
  retry: ["重试", "Retry"],
  pause: ["暂停", "Pause"],
  resume: ["继续", "Resume"],
  source: ["来源", "Source"],
  status: ["状态", "Status"],
  started: ["开始时间", "Started"],
  duration: ["耗时", "Duration"],
  logs: ["日志", "Logs"],
  command: ["命令", "Command"],
  cwd: ["工作目录", "Working directory"],
  run: ["执行", "Run"],
  insert: ["插入终端", "Insert"],
  execute: ["后台执行", "Run as job"],
  confirmRun: [
    "确认将此命令发送到当前终端？",
    "Send this command to the active terminal?",
  ],
  create: ["新建", "Create"],
  import: ["导入", "Import"],
  export: ["导出", "Export"],
  importHint: [
    "导入主机 JSON 或 OpenSSH config；known_hosts 只匹配已有主机，并将文件中匹配的公钥指纹作为明确的信任依据。请仅导入可信文件。导出默认不包含凭据。",
    "Import host JSON or OpenSSH config. known_hosts matches existing hosts and explicitly trusts matching public keys from that file. Use a trusted file. Exports omit credentials by default.",
  ],
  trust: ["信任此指纹", "Trust this fingerprint"],
  fingerprint: ["SSH 主机指纹", "SSH host fingerprint"],
  trustHint: [
    "请通过独立可信渠道核对指纹。变化的指纹可能意味着更换主机或遭到拦截。",
    "Verify this fingerprint through an independent trusted channel. A changed fingerprint may indicate a replaced host or interception.",
  ],
  probe: ["检查主机指纹", "Inspect host fingerprint"],
  test: ["测试连接", "Test connection"],
  otp: ["人工认证", "Interactive authentication"],
  otpHint: [
    "回答只用于本次 SSH 认证，不会写入日志。",
    "Answers are only used for this SSH authentication and are not logged.",
  ],
  approved: ["已批准", "Approved"],
  revoked: ["已撤销", "Revoked"],
  pending: ["待批准", "Pending approval"],
  client: ["客户端", "Client"],
  clientName: ["客户端名称", "Client name"],
  redirect: ["回调地址（每行一个）", "Redirect URIs (one per line)"],
  scopes: ["工具权限", "Tool scopes"],
  allowedHosts: ["允许访问的主机", "Allowed hosts"],
  allHosts: ["所有主机（明确完全授权）", "All hosts (explicit full access)"],
  revoke: ["撤销", "Revoke"],
  approve: ["批准", "Approve"],
  mcpHint: [
    "Web 管理员会话与 MCP 授权独立。客户端仅能操作授权的主机与工具。",
    "Web administrator sessions and MCP grants are separate. Clients can use only approved hosts and tools.",
  ],
  mcpURL: ["Streamable HTTP 接入地址", "Streamable HTTP endpoint"],
  mcpHelp: [
    "ChatGPT：创建远程 MCP 接入并完成 OAuth。Codex 或通用客户端使用此地址及 OAuth；大文件走独立 HTTPS 数据通道。",
    "ChatGPT: add this remote MCP endpoint and complete OAuth. Codex or compatible clients use this endpoint and OAuth. Large files use a separate HTTPS channel.",
  ],
  mcpFileLimit: [
    "仅返回下载链接不等于写入 ChatGPT 文件库。真实附件能力取决于客户端授权与接口支持。",
    "A download link does not mean a file was written into ChatGPT storage. Attachment support depends on the authorized client.",
  ],
  actor: ["操作者", "Actor"],
  action: ["操作", "Action"],
  result: ["结果", "Result"],
  time: ["时间", "Time"],
  resources: ["进程资源", "Process resources"],
  memory: ["RSS", "RSS"],
  cpu: ["CPU", "CPU"],
  readOnly: ["只读", "Read only"],
  saved: ["已保存", "Saved"],
  copied: ["已复制", "Copied"],
  copyFailed: [
    "浏览器拒绝复制，请手动选择文本。",
    "Clipboard access denied. Select and copy the text manually.",
  ],
  unsafePaste: [
    "粘贴包含多行或长文本。请确认内容后发送。",
    "This paste contains multiple lines or a long text. Review before sending.",
  ],
  longPasteConfirm: [
    "确认长命令与多行粘贴",
    "Confirm long and multiline pastes",
  ],
  fontSize: ["终端字号", "Terminal font size"],
  offline: [
    "网络连接中断；已提交的会话与任务仍在服务器继续。",
    "Network disconnected; submitted sessions and jobs continue on the server.",
  ],
  historyGap: [
    "部分历史输出已超过保留配额；此视图不是完整历史。可使用 tmux 重绘或重新打开应用界面。",
    "Some output exceeded retention limits. This is not a complete transcript. Use tmux redraw or redraw the application.",
  ],
  controlRequired: [
    "当前为观察模式，请先接管输入。",
    "You are observing. Take control before typing.",
  ],
  controlLost: [
    "输入控制已被接管或租约过期。",
    "Input control was taken over or the lease expired.",
  ],
  saveConflict: [
    "远端文件已变化，保存被拒绝。请重新读取并合并修改。",
    "The remote file changed; saving was rejected. Reload and merge your edits.",
  ],
  view: ["查看", "View"],
  back: ["返回", "Back"],
  security: ["安全", "Security"],
  about: ["关于", "About"],
  notice: ["提示", "Notice"],
  finish: ["完成", "Done"],
  error: ["错误", "Error"],
  keyboard: ["辅助键盘", "Keyboard"],
  customKeys: ["自定义辅助按键", "Custom keys"],
  customKeyHint: [
    'JSON 数组，例如 [{"label":"Ctrl+L","value":"\\u000c"}]。只保存按键偏好，不保存终端内容。',
    'JSON array, e.g. [{"label":"Ctrl+L","value":"\\u000c"}]. Only key preferences are stored.',
  ],
  refreshList: ["刷新列表", "Refresh list"],
  connectionAlive: ["会话云端保活", "Sessions stay online"],
  clear: ["清理", "Clear"],
  copyId: ["复制 ID", "Copy ID"],
  disconnectConfirm: [
    "这会结束该 SSH 会话，其中运行的程序可能中止。是否继续？",
    "This ends the SSH session and may stop programs running in it. Continue?",
  ],
  terminateTmuxConfirm: [
    "这会结束该会话，并尝试关闭对应的远端 tmux；其中运行的任务可能中止。是否继续？",
    "This ends the GoSSH session and attempts to close its remote tmux session. Running work may stop. Continue?",
  ],
  revealStoredPassword: ["显示已保存密码", "Show stored password"],
  revealStoredPrivateKey: ["显示已保存私钥", "Show stored private key"],
  hideStoredCredential: ["隐藏明文", "Hide plaintext"],
  noStoredCredential: ["未保存这类凭据", "No credential of this type is stored"],
  viewCredentialHint: ["仅显示 30 秒，切到后台会立即隐藏。", "Hidden after 30 seconds or when you leave this tab."],
  authSaved: ["留空保留已存凭据", "Leave blank to keep stored credentials"],
  nameRequired: [
    "请填写名称、地址及用户名。",
    "Name, address and username are required.",
  ],
  hostCreated: ["主机已保存", "Host saved"],
  transferStarted: ["传输已提交", "Transfer submitted"],
  waiting: ["等待中", "Waiting"],
  emptyDirectory: ["目录为空", "Directory is empty"],
  noMatch: ["没有匹配项", "No matching items"],
  notConnected: ["尚未连接", "Not connected"],
  external: [
    "来源内容请自行判断；远端输出不具有管理指令权限。",
    "Remote output is untrusted data and does not carry administrative authority.",
  ],
  "common.close": ["关闭", "Close"],
  "common.save": ["保存", "Save"],
  "common.cancel": ["取消", "Cancel"],
  "sftp.editorTitle": ["编辑 {name}", "Edit {name}"],
  "sftp.editorWrap": ["自动换行", "Wrap lines"],
  "sftp.editorWrapTitle": ["切换自动换行", "Toggle line wrapping"],
  "sftp.editorEncodingGb18030": ["GB18030 · 只读", "GB18030 · read only"],
  "sftp.editorEncodingUtf8": ["UTF-8", "UTF-8"],
  "sftp.editorStatusDirty": ["未保存", "Unsaved"],
  "sftp.editorStatusSaved": ["已保存", "Saved"],
  "sftp.editorNoChanges": ["没有未保存修改", "No unsaved changes"],
  "sftp.editorSaving": ["保存中…", "Saving…"],
  "sftp.editorSavingWait": ["请等待保存完成", "Wait for saving to finish"],
  "sftp.editorDirtyTitle": ["放弃修改？", "Discard changes?"],
  "sftp.editorDirtyMessage": [
    "{name} 有未保存修改。",
    "{name} has unsaved changes.",
  ],
  "sftp.editorDiscard": ["放弃修改", "Discard"],
  "terminal.selectionStart": ["选区起点", "Selection start"],
  "terminal.selectionEnd": ["选区终点", "Selection end"],
};
let locale: "zh" | "en" = (() => {
  try {
    return localStorage.getItem("cloudssh-go-language") === "en" ? "en" : "zh";
  } catch {
    return "zh";
  }
})();
const listeners = new Set<() => void>();
export function t(
  key: string,
  values: Record<string, string | number> = {},
): string {
  let result = dictionary[key]?.[locale === "zh" ? 0 : 1] ?? key;
  for (const [k, v] of Object.entries(values))
    result = result.replaceAll(`{${k}}`, String(v));
  return result;
}
export function getLocale() {
  return locale;
}
export function setLocale(value: "zh" | "en") {
  locale = value;
  try {
    localStorage.setItem("cloudssh-go-language", value);
  } catch {}
  document.documentElement.lang = value === "zh" ? "zh-CN" : "en";
  listeners.forEach((f) => f());
}
export function onLocaleChange(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}
export function translateDocument(root: Document | HTMLElement = document) {
  root.querySelectorAll<HTMLElement>("[data-i18n]").forEach((el) => {
    el.textContent = t(el.dataset.i18n!);
  });
  root.querySelectorAll<HTMLElement>("[data-i18n-title]").forEach((el) => {
    el.title = t(el.dataset.i18nTitle!);
  });
}
