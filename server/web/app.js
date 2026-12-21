const { createApp, ref, reactive, onMounted, onUnmounted, computed, watch, nextTick } = Vue;

createApp({
  setup() {
    const page = ref('dashboard');
    const deviceDetailTab = ref('overview');
    const token = ref(localStorage.getItem('s5m_next_token') || '');
    const loginUser = ref('admin');
    const loginPass = ref('');
    const loggingIn = ref(false);
    const currentUser = ref(localStorage.getItem('s5m_next_user') || '');
    const pwdDialog = ref(false);
    const pwdForceRequired = ref(false);
    const pwdSaving = ref(false);
    const pwdForm = reactive({ old: '', new: '', confirm: '' });

    const overview = ref({});
    const TELEMETRY_FRESHNESS_MS = 15000;
    // Telemetry freshness is based only on the server receive timestamp. Agent
    // heartbeat and Agent wall-clock sample timestamps are not substitutes.
    const isTelemetryFresh = (node, now = Date.now()) => {
      const receivedAt = Number(node && (node.telemetryUpdatedAt || node.telemetry_updated_at_ms)) || 0;
      return node && node.telemetryStale !== true && node.telemetry_stale !== true
        && receivedAt > 0 && now >= receivedAt && now - receivedAt <= TELEMETRY_FRESHNESS_MS;
    };
    const formatTelemetrySampledAt = (sampledAtMs) => {
      const timestamp = Number(sampledAtMs);
      if (!Number.isFinite(timestamp) || timestamp <= 0) return '';
      const date = new Date(timestamp);
      if (!Number.isFinite(date.getTime())) return '';
      const pad = value => String(value).padStart(2, '0');
      return date.getFullYear() + '/' + pad(date.getMonth() + 1) + '/' + pad(date.getDate()) + ' ' +
        pad(date.getHours()) + ':' + pad(date.getMinutes()) + ':' + pad(date.getSeconds());
    };
    const formatAgentTimestamp = (unixSeconds) => {
      const seconds = Number(unixSeconds);
      if (!Number.isFinite(seconds) || seconds <= 0) return '';
      const date = new Date(seconds * 1000);
      if (!Number.isFinite(date.getTime())) return '';
      const pad = value => String(value).padStart(2, '0');
      return date.getFullYear() + '/' + pad(date.getMonth() + 1) + '/' + pad(date.getDate()) + ' ' +
        pad(date.getHours()) + ':' + pad(date.getMinutes()) + ':' + pad(date.getSeconds());
    };
    const normalizeTelemetryFields = (status, receivedAt, previousSampledAt = 0) => {
      const stale = status.telemetry_stale === true;
      return {
        connections: stale ? 0 : Math.max(0, Number(status.connections) || 0),
        uploadSpeed: stale ? 0 : Math.max(0, Number(status.upload_speed) || 0),
        downloadSpeed: stale ? 0 : Math.max(0, Number(status.download_speed) || 0),
        uploadTotal: Math.max(0, Number(status.upload_total) || 0),
        downloadTotal: Math.max(0, Number(status.download_total) || 0),
        telemetryError: [status.traffic_error, status.connections_error].filter(Boolean).join('；'),
        telemetryStale: stale,
        telemetrySampledAt: Number(status.telemetry_sampled_at_ms) > 0 ? Number(status.telemetry_sampled_at_ms) : Math.max(0, Number(previousSampledAt) || 0),
        telemetryUpdatedAt: Number(receivedAt) || 0
      };
    };
    // Keep the live dashboard health decision identical to the backend helper.
    // Legacy Agents may omit TUN readback, but rule verification, digest and
    // activated generation are always required before counting Mihomo healthy.
    const remoteAgentMihomoHealthy = (online, apiHealthy, status) => {
      if (!online || !apiHealthy || !status || typeof status !== 'object') return false;
      if (status.mihomo_runtime_rules_verified !== true) return false;
      if (Object.prototype.hasOwnProperty.call(status, 'mihomo_runtime_config_readback')
          && status.mihomo_runtime_config_readback !== true) return false;
      if (typeof status.runtime_config_sha256 !== 'string'
          || !/^[a-f0-9]{64}$/i.test(status.runtime_config_sha256)) return false;
      const generation = status.runtime_config_generation;
      return typeof generation === 'number' && Number.isFinite(generation)
        && Number.isInteger(generation) && generation > 0;
    };
    const withRemoteNodeCounts = (current, nodes) => {
      const online = nodes.filter(node => node.online === true).length;
      const mihomoHealthy = nodes.filter(node => node.online === true && node.healthy === true).length;
      return { ...current, remote_nodes: nodes, agent_online: online, remote_online: online,
        mihomo_healthy: mihomoHealthy, remote_mihomo_healthy: mihomoHealthy };
    };
    // Aggregate only remote Agent Mihomo telemetry; never mix in controller-local traffic.
    const traffic = computed(() => {
      const nodes = Array.isArray(overview.value.remote_nodes) ? overview.value.remote_nodes : [];
      const now = Date.now();
      const totals = { up: 0, down: 0, conns: 0, uploadTotal: 0, downloadTotal: 0, contributingNodes: 0 };
      nodes.forEach(node => {
        totals.uploadTotal += Math.max(0, Number(node.uploadTotal) || 0);
        totals.downloadTotal += Math.max(0, Number(node.downloadTotal) || 0);
        if (node.online === true && node.healthy === true && isTelemetryFresh(node, now)) {
          totals.up += Math.max(0, Number(node.uploadSpeed) || 0);
          totals.down += Math.max(0, Number(node.downloadSpeed) || 0);
          totals.conns += Math.max(0, Number(node.connections) || 0);
          totals.contributingNodes++;
        }
      });
      return totals;
    });
    const realtimeStatus = ref('disconnected');
    let browserEventsSocket = null;
    let browserEventsRetryTimer = null;
    let browserEventsStopped = false;
    let browserEventsConnecting = false;
    let browserEventsGeneration = 0;
    let staleStatusTimer = null;
    const browserWSRequests = new Map();
    const telemetryLastRenderAt = new Map();
    const telemetryLastReceivedAt = new Map();
    const telemetryLastSeq = new Map();
    let overviewTimer = null;
    let overviewResyncRequested = false;
    const proxies = ref([]);
    const loadingProxies = ref(false);

    const newMachineCode = ref('');
    const generatedToken = ref('');
    const generating = ref(false);
    const agentEntries = ref([]);
    const agentLoadError = ref('');
    const agentLoading = ref(false);
    const agentSearch = ref('');
    const agentStatusFilter = ref('all');
    const deviceNoteDialog = ref(false);
    const deviceNoteMachineCode = ref('');
    const deviceNoteDraft = ref('');
    const savingDeviceNote = ref(false);
    const filteredAgentEntries = computed(() => {
      const query = String(agentSearch.value || '').trim().toLowerCase();
      return agentEntries.value.filter(item => {
        const matchesQuery = !query || [item.note, item.code, item.hostname, item.os, item.arch, item.runtimePlatform].some(value => String(value || '').toLowerCase().includes(query));
        const matchesStatus = agentStatusFilter.value === 'all'
          || (agentStatusFilter.value === 'online' && item.online)
          || (agentStatusFilter.value === 'offline' && !item.online);
        return matchesQuery && matchesStatus;
      });
    });
    const subUrl = ref('');
    const subUrlError = ref('');
    let subscriptionLoadGeneration = 0;
    let subscriptionLoadedMachineCode = '';
    const configYaml = ref('');
    const nodeConfigNeedsReview = ref(false);
    const nodeConfigReviewReason = ref('');
    const configTunEnabled = ref(false);
    const configDnsEnabled = ref(false);
    const configDnsNameservers = ref('');
    const configDnsFallback = ref('');
    const configDnsDefaultNameservers = ref('');
    const configDnsProxyServerNameservers = ref('');
    const selectedConfigNode = ref('');
    const savingConfig = ref(false);
    const applyingConfig = ref(false);
    const smartdnsYaml = ref('');
    const smartdnsUpstreamInput = ref('');
    const smartdnsDomesticUpstreamInput = ref('');
    const loadingSmartDNS = ref(false);
    const applyingSmartDNS = ref(false);
    const smartdnsResult = ref('');
    const smartdnsStatus = ref({ available:false, running:false, dnsHealthy:false, version:'', configHash:'', lastError:'' });
    const selectedSmartDNSNode = computed(() => agentEntries.value.find(item => item.code === String(selectedConfigNode.value || '').trim()) || null);
    const smartdnsRuntimeView = computed(() => {
      const node = selectedSmartDNSNode.value;
      const empty = { label:'未选择节点', type:'info', detail:'先选择一个 Agent 节点。', imageLabel:'—', programLabel:'—', controlLabel:'—', enabledLabel:'—', processLabel:'—', listenerLabel:'—', healthLabel:'—', version:'', configHash:'', lastError:'' };
      if (!selectedConfigNode.value) return empty;
      if (!node) return { ...empty, label:'等待节点数据', detail:'正在读取节点绑定信息与运行状态。' };
      const version = String(node.smartdnsVersion || smartdnsStatus.value.version || '');
      const configHash = String(node.smartdnsConfigHash || smartdnsStatus.value.configHash || '');
      const lastError = String(node.smartdnsLastError || smartdnsStatus.value.lastError || '');
      const live = node.online && node.runtimeReported;
      const knownImage = live && node.smartdnsImageIncludedReported;
      const hasImage = knownImage && node.smartdnsImageIncluded;
      const capable = live && node.smartdnsCapabilityReported && node.smartdnsBinaryAvailable;
      const value = (reported, current, yes, no) => !live || !reported ? (node.online ? '未上报' : '离线') : (current ? yes : no);
      const base = {
        version, configHash, lastError,
        imageLabel: knownImage ? (hasImage ? 'SmartDNS 镜像' : '无 SmartDNS 镜像') : (node.online ? '未上报' : '离线'),
        programLabel: !knownImage ? (node.online ? '等待能力上报' : '离线') : (!hasImage ? '不适用' : (!node.smartdnsCapabilityReported ? '能力未上报' : (node.smartdnsBinaryAvailable ? (version || '已安装 · 版本未上报') : '程序不可用'))),
        controlLabel: !hasImage ? (knownImage ? '不支持' : '未确认') : (!node.smartdnsControlSupportedReported ? '未上报' : (node.smartdnsControlSupported ? '支持远程管理' : 'Agent 版本不支持')),
        enabledLabel: !hasImage ? '不适用' : (!node.smartdnsEnabledReported ? (node.online ? '未上报' : '离线') : (node.smartdnsStatePending ? `Agent ${node.smartdnsEnabled ? '已启用' : '已禁用'} · 主控目标 ${node.smartdnsDesiredEnabled ? '启用' : '禁用'}（待同步）` : (node.smartdnsEnabled ? '已启用' : '已禁用'))),
        processLabel: !capable ? (!hasImage && knownImage ? '不适用' : (node.online ? '未确认' : '离线')) : value(node.smartdnsRunningReported, node.smartdnsRunning, '运行中', '未运行'),
        listenerLabel: !capable ? (!hasImage && knownImage ? '不适用' : '未确认') : value(node.smartdnsDomesticReported, node.smartdnsDomesticListener, '已配置', '未配置'),
        healthLabel: !capable ? (!hasImage && knownImage ? '不适用' : '未确认') : (!node.smartdnsEnabledReported ? (node.online ? '未上报' : '离线') : (!node.smartdnsEnabled ? '未启用' : (!node.smartdnsRunningReported ? '未上报' : (!node.smartdnsRunning ? '未运行' : value(node.smartdnsDNSHealthReported, node.smartdnsDNSHealthy, node.smartdnsDNSDegraded ? '查询可用 · 上游降级' : '检查通过', node.smartdnsDNSDegraded ? '检查失败 · 上游异常' : '检查失败')))))
      };
      if (!node.online) return { ...base, label:'Agent 离线', type:'danger', detail:'当前状态不可确认；历史上报仅供参考，恢复连接后会自动刷新。' };
      if (!node.runtimeReported) return { ...base, label:'等待状态上报', type:'warning', detail:'Agent 已连接，等待第一份有效运行状态。' };
      if (!node.smartdnsImageIncludedReported) return { ...base, label:'镜像能力未上报', type:'warning', detail:'当前 Agent 尚未报告镜像能力，暂不判断 SmartDNS 是否存在。' };
      if (!node.smartdnsImageIncluded) return { ...base, label:'此镜像不包含 SmartDNS', type:'info', detail:'这是无 SmartDNS 镜像；SmartDNS 专属配置和运行状态不适用。' };
      if (!node.smartdnsCapabilityReported) return { ...base, label:'SmartDNS 能力未上报', type:'warning', detail:'镜像包含 SmartDNS，但 Agent 尚未报告程序检测结果。' };
      if (!node.smartdnsBinaryAvailable) return { ...base, label:'SmartDNS 程序不可用', type:'danger', detail:'镜像声明包含 SmartDNS，但当前未检测到可用程序。' };
      if (!node.smartdnsEnabledReported) return { ...base, label:'Agent 开关状态未上报', type:'warning', detail:'主控端保存的目标状态不能代替 Agent 实际状态；等待 Agent 上报后再操作。' };
      if (node.smartdnsStatePending) return { ...base, label:'主控目标与 Agent 状态不一致', type:'warning', detail:`主控目标为${node.smartdnsDesiredEnabled ? '启用' : '禁用'}，Agent 当前上报为${node.smartdnsEnabled ? '启用' : '禁用'}；等待状态同步完成后再切换。` };
      if (node.smartdnsEnabledReported && !node.smartdnsEnabled) return { ...base, label:node.smartdnsRunning ? '已禁用但进程仍运行' : '已禁用', type:node.smartdnsRunning ? 'warning' : 'info', detail:node.smartdnsRunning ? '配置要求停止服务，但检测到残留进程。' : '该节点已关闭 SmartDNS。' };
      if (!node.smartdnsRunningReported) return { ...base, label:'进程状态未上报', type:'warning', detail:'已启用 SmartDNS，等待进程状态上报。' };
      if (!node.smartdnsRunning) return { ...base, label:'已启用但服务未运行', type:'danger', detail:'节点配置要求启用 SmartDNS，但未检测到运行进程。' };
      if (!node.smartdnsDNSHealthReported) return { ...base, label:'DNS 健康状态未上报', type:'warning', detail:'进程运行中，等待 DNS 健康检查结果。' };
      if (!node.smartdnsDNSHealthy) return { ...base, label:node.smartdnsDNSDegraded ? 'DNS 健康检查失败（上游异常）' : 'DNS 健康检查失败', type:'danger', detail:node.smartdnsDNSDegraded ? 'SmartDNS 进程仍在运行，但本地 DNS 检查未通过，且至少一个 DoH 上游或客户端路径异常；不会把上游故障误判为进程故障。' : 'SmartDNS 进程运行中，但 DNS 健康检查未通过。' };
      if (node.smartdnsDNSDegraded) return { ...base, label:'DNS 查询可用，但上游降级', type:'warning', detail:'本地 DNS 查询仍可用，但一个或多个 DoH 上游端点、地址族或客户端路径异常；请查看 Agent 诊断信息。' };
      return { ...base, label:'运行正常', type:'success', detail:'SmartDNS 已启用，进程运行中，本地 DNS 与已探测上游均未报告异常。' };
    });
    const smartdnsRoutingMode = ref('shared');
    const smartdnsRoutingStrategy = ref('fallback');
    const smartdnsIPv4ProxyName = ref('');
    const smartdnsIPv6ProxyName = ref('');
    const smartdnsPerClientRoutesInput = ref('[]');
    const smartdnsProxyOptions = computed(() => {
      const code = String(selectedConfigNode.value || '').trim();
      return proxies.value
        .filter(p => String(p.machine_code || '').trim() === code && p.enabled === true)
        .slice()
        .sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
    });
    const smartdnsPerClientLocked = ref(true);
    const savingSmartDNSRouting = ref(false);
    let smartdnsLoadGeneration = 0;
    let smartdnsRoutingLoadGeneration = 0;
    let smartdnsApplyGeneration = 0;
    watch(selectedConfigNode, (code) => {
      smartdnsLoadGeneration++;
      smartdnsRoutingLoadGeneration++;
      smartdnsApplyGeneration++;
      smartdnsPerClientLocked.value = true;
      smartdnsRoutingMode.value = 'shared';
      smartdnsPerClientRoutesInput.value = '[]';
      smartdnsRoutingStrategy.value = 'fallback';
      smartdnsIPv4ProxyName.value = '';
      smartdnsIPv6ProxyName.value = '';
      applyingSmartDNS.value = false;
      loadingSmartDNS.value = false;
      smartdnsYaml.value = '';
      smartdnsUpstreamInput.value = '';
      smartdnsDomesticUpstreamInput.value = '';
      smartdnsResult.value = '';
      smartdnsStatus.value = { available:false, running:false, dnsHealthy:false, version:'', configHash:'', lastError:'' };
      configYaml.value = '';
      nodeConfigNeedsReview.value = false;
      nodeConfigReviewReason.value = '';
      syncConfigQuickSettingsFromYaml();
      // The subscription URL is device-scoped and must follow every selection.
      loadSettings();
      if (code && String(code).trim()) {
        // Both editors follow the same node selection; load immediately on every change.
        loadNodeConfig();
        loadSmartDNSConfig();
        loadSmartDNSRoutingStrategy();
      }
    });
    let nodeConfigLoadGeneration = 0;
    const publishing = ref(false);
    const kernelUpdateDialog = ref(false);
    const kernelUpdateMachineCode = ref('');
    const kernelUpdateVersion = ref('');
    const kernelUpdateSHA256 = ref('');
    const kernelUpdateInfo = ref(null);
    const kernelUpdateInfoLoading = ref(false);
    const queueingKernelUpdate = ref(false);
    const systemLogs = ref('');
    const loadingSystemLogs = ref(false);
    const restoringBackup = ref(false);

    const proxyDialog = ref(false);
    const proxyForm = reactive({ id: 0, name: '', type: 'socks5', server: '', port: 1080, machine_code: '', source_cidr: '0.0.0.0/0', enabled: true, username: '', password: '', extra_json: '{}' });
    const savingProxy = ref(false);
    const machineProxyModes = reactive({});
    const savingMachineProxyMode = reactive({});
    const savingMachineSmartDNS = reactive({});

    const showImport = ref(false);
    const importTab = ref('text');
    const importText = ref('');
    const importing = ref(false);
    const importMachineCode = ref('');
    const selectedProxyIds = ref([]);
    const proxyTableRef = ref(null);
    const allFilteredProxiesSelected = computed(() => filteredProxies.value.length > 0 && filteredProxies.value.every(row => selectedProxyIds.value.includes(Number(row.id))));
    const bulkMachineCode = ref('');
    const bulkProxyBusy = ref(false);
    const proxySearch = ref('');

    // ======== 分组管理逻辑 ========
    const activeGroup = ref('ALL');
    
    // 获取所有存在的机器码（从已注册的 Agent 和 现有代理节点中提取）
    // 绑定下拉框保留所有已注册 Agent；代理分组只显示当前确实有代理的机器码。
    const availableMachineCodes = computed(() => {
      const set = new Set();
      agentEntries.value.forEach(a => { if (a.code) set.add(a.code); });
      proxies.value.forEach(p => { if (p.machine_code) set.add(p.machine_code); });
      return Array.from(set).sort();
    });
    const proxyGroupCodes = computed(() => Array.from(new Set(
      proxies.value.map(p => p.machine_code).filter(Boolean)
    )).sort());
    const agentEntryByCode = computed(() => {
      const map = {};
      agentEntries.value.forEach(item => { if (item && item.code) map[item.code] = item; });
      return map;
    });
    const machineCodeOptionLabel = (code) => {
      const item = agentEntryByCode.value[code];
      if (!item) return code + '（未注册/待核对）';
      return (item.note ? item.note + ' · ' : '') + code + (item.hostname ? ' · ' + item.hostname : '') + (item.online ? '（在线）' : '（离线）');
    };
    const proxyGroupLabel = (code) => {
      const item = agentEntryByCode.value[code];
      return item && (item.note || item.hostname) ? `设备: ${item.note || item.hostname}${item.note && item.hostname ? ' · ' + item.hostname : ''} · ${code}` : `设备: ${code}`;
    };
    const machineCodeStatus = (code) => {
      const item = agentEntryByCode.value[code];
      if (!item) return '设备未注册或状态未知';
      if (!item.online) return 'Agent 离线 · Mihomo 状态未知';
      const runtimeStatus = {
        mihomo_runtime_rules_verified: item.mihomoRuntimeRulesVerified,
        runtime_config_sha256: item.runtimeConfigSHA256,
        runtime_config_generation: item.runtimeConfigGeneration
      };
      if (typeof item.mihomoRuntimeConfigReadback === 'boolean') {
        runtimeStatus.mihomo_runtime_config_readback = item.mihomoRuntimeConfigReadback;
      }
      let mihomo = '';
      if (!item.mihomoRunning) mihomo = item.runtimeReported ? 'Mihomo 未运行' : 'Mihomo 状态未上报';
      else if (!item.mihomoApiHealthy) mihomo = 'Mihomo API 异常';
      else if (remoteAgentMihomoHealthy(true, item.mihomoApiHealthy, runtimeStatus)) mihomo = 'Mihomo 正常';
      else if (item.mihomoRuntimeRulesReadback === false || item.mihomoRuntimeRulesVerified === false) mihomo = '规则回读异常';
      else if (item.mihomoRuntimeRulesVerified !== true) mihomo = '规则回读待确认';
      else if (item.mihomoRuntimeConfigReadback === false) mihomo = 'TUN 回读异常';
      else if (!/^[a-f0-9]{64}$/i.test(String(item.runtimeConfigSHA256 || ''))) mihomo = '运行配置摘要未确认';
      else mihomo = '配置代次未确认';
      return 'Agent 在线 · ' + mihomo + (item.hostname ? ' · ' + item.hostname : '');
    };
    const selectedMachineProxies = computed(() => {
      const machineCode = String(selectedConfigNode.value || '').trim();
      if (!machineCode) return [];
      return proxies.value.filter(proxy =>
        String(proxy.machine_code || '').trim() === machineCode
      );
    });
    const getMachineProxyCount = (code) => {
      const machineCode = String(code || '').trim();
      return proxies.value.filter(p => String(p.machine_code || '').trim() === machineCode).length;
    };
    // Do not infer whether a dedicated YAML exists from the proxy count.
    // The node-config GET endpoint may initialize a default YAML on first access.
    const nodeConfigState = () => '可在设备详情中查看/编辑';
    const openProxiesForMachine = (code) => {
      activeGroup.value = code;
      switchPage('proxies');
    };
    const openNodeConfigForMachine = (code) => {
      const target = String(code || '').trim();
      const alreadySelected = String(selectedConfigNode.value || '').trim() === target;
      selectedConfigNode.value = target;
      deviceDetailTab.value = 'overview';
      switchPage('device-detail');
      // Re-opening the same device must refresh its persisted configuration too;
      // the selected-node watcher only runs when the identity actually changes.
      if (alreadySelected && target) {
        loadNodeConfig();
        loadSmartDNSConfig();
        loadSmartDNSRoutingStrategy();
      }
    };

    const filteredProxies = computed(() => {
      let list = proxies.value;
      if (activeGroup.value === 'UNBOUND') list = list.filter(p => !p.machine_code);
      else if (activeGroup.value !== 'ALL') {
        list = list.filter(p => String(p.machine_code || '').trim() === String(activeGroup.value || '').trim());
      }
      const query = String(proxySearch.value || '').trim().toLowerCase();
      if (!query) return list;
      return list.filter(proxy => [
        proxy.name, proxy.type, proxy.server, proxy.port, proxy.source_cidr, proxy.machine_code
      ].some(value => String(value ?? '').toLowerCase().includes(query)));
    });

    const getUnboundCount = () => proxies.value.filter(p => !p.machine_code).length;
    // =============================

    // Normalize upstream Mihomo version strings before the UI adds its display prefix.
    // Accept plain versions and repeated v/V prefixes without rendering vv1.19.33.
    const normalizeMihomoVersion = (value) => {
      return String(value || '').trim().replace(/^(?:v)+/i, '');
    };

    const fmtBytes = (n) => {
      n = Number(n) || 0;
      if (n < 1024) return n + ' B';
      const units = ['KB','MB','GB','TB'];
      let i = -1;
      do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
      return n.toFixed(2) + ' ' + units[i];
    };

    const fmtSpeed = (n) => {
      n = Math.max(0, Number(n) || 0);
      if (n < 1024) return n.toFixed(0) + ' B/s';
      if (n < 1024 * 1024) return (n / 1024).toFixed(2) + ' KB/s';
      if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MB/s';
      return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB/s';
    };

    const authHeaders = (extra) => Object.assign({ 'Authorization': 'Bearer ' + token.value }, extra || {});
    const showMsg = (msg, type) => { ElementPlus.ElMessage({ message: msg, type: type || 'info', duration: 3000 }); };

    async function api(path, opts) {
      opts = opts || {};
      opts.headers = authHeaders(opts.headers || {});
      const res = await fetch(path, opts);
      if (res.status === 401) { logout(); throw new Error('登录已失效'); }
      return res;
    }

    async function parseErr(res) {
      try { const d = await res.json(); return d.error || d.message || ('HTTP ' + res.status); }
      catch (e) { return 'HTTP ' + res.status; }
    }

    const sendBrowserWSControl = (payload) => new Promise((resolve, reject) => {
      const socket = browserEventsSocket;
      if (!socket || socket.readyState !== WebSocket.OPEN || realtimeStatus.value !== 'connected') {
        reject(new Error('实时通道未连接；请等待 WebSocket 恢复后重试'));
        return;
      }
      const requestId = (window.crypto && typeof window.crypto.randomUUID === 'function')
        ? window.crypto.randomUUID()
        : String(Date.now()) + '-' + Math.random().toString(16).slice(2);
      const timeout = setTimeout(() => {
        browserWSRequests.delete(requestId);
        reject(new Error('实时操作等待超时，请刷新节点状态后确认任务是否已排队'));
      }, 15000);
      browserWSRequests.set(requestId, {
        resolve: (value) => { clearTimeout(timeout); resolve(value); },
        reject: (error) => { clearTimeout(timeout); reject(error); }
      });
      try { socket.send(JSON.stringify({ ...payload, request_id: requestId })); }
      catch (error) {
        clearTimeout(timeout);
        browserWSRequests.delete(requestId);
        reject(new Error('发送实时操作失败：' + (error.message || 'WebSocket 已断开')));
      }
    });

    const rejectPendingBrowserWSRequests = (message) => {
      for (const [requestId, pending] of browserWSRequests.entries()) {
        browserWSRequests.delete(requestId);
        pending.reject(new Error(message));
      }
    };

    const stopBrowserEvents = () => {
      browserEventsStopped = true;
      browserEventsConnecting = false;
      browserEventsGeneration++;
      realtimeStatus.value = 'disconnected';
      if (browserEventsRetryTimer !== null) clearTimeout(browserEventsRetryTimer);
      browserEventsRetryTimer = null;
      rejectPendingBrowserWSRequests('实时通道已断开，请重新连接后重试');
      if (browserEventsSocket) {
        const socket = browserEventsSocket;
        browserEventsSocket = null;
        socket.onclose = null;
        try { socket.close(); } catch (_) {}
      }
    };

    const updateDashboardAgentStatus = (code, status, lastSeen) => {
      const current = overview.value || {};
      const nodes = Array.isArray(current.remote_nodes) ? current.remote_nodes.slice() : [];
      const index = nodes.findIndex(node => String(node.machine_code || '') === String(code));
      if (index < 0) return;
      const previous = nodes[index] || {};
      const apiHealthy = Object.prototype.hasOwnProperty.call(status, 'mihomo_api_healthy')
        ? status.mihomo_api_healthy === true : status.mihomo_healthy === true;
      const runtimeRulesVerified = typeof status.mihomo_runtime_rules_verified === 'boolean'
        ? status.mihomo_runtime_rules_verified : null;
      const healthy = remoteAgentMihomoHealthy(true, apiHealthy, status);
      nodes.splice(index, 1, {
        ...previous,
        hostname: String(status.hostname || previous.hostname || ''),
        online: true,
        healthy,
        mihomo_api_online: apiHealthy,
        mihomo_runtime_rules_verified: runtimeRulesVerified,
        mihomo_runtime_rules_readback: typeof status.mihomo_runtime_rules_readback === 'boolean' ? status.mihomo_runtime_rules_readback : null,
        mihomo_runtime_config_readback: typeof status.mihomo_runtime_config_readback === 'boolean' ? status.mihomo_runtime_config_readback : null,
        runtime_config_sha256: typeof status.runtime_config_sha256 === 'string' ? status.runtime_config_sha256 : '',
        runtime_config_generation: Number.isSafeInteger(status.runtime_config_generation) && status.runtime_config_generation > 0 ? status.runtime_config_generation : 0,
        mihomo_version: status.mihomo_version || previous.mihomo_version || '',
        // Heartbeat/status events must not refresh or overwrite telemetry. Only
        // an explicit server receive timestamp can advance the telemetry sample.
        ...(Number(status.telemetry_received_at_ms) > 0 ? {
          connections: status.telemetry_stale === true ? 0 : Math.max(0, Number(status.connections) || 0),
          downloadSpeed: status.telemetry_stale === true ? 0 : Math.max(0, Number(status.download_speed) || 0),
          uploadSpeed: status.telemetry_stale === true ? 0 : Math.max(0, Number(status.upload_speed) || 0),
          downloadTotal: Number.isFinite(Number(status.download_total)) ? Math.max(0, Number(status.download_total)) : Math.max(0, Number(previous.downloadTotal) || 0),
          uploadTotal: Number.isFinite(Number(status.upload_total)) ? Math.max(0, Number(status.upload_total)) : Math.max(0, Number(previous.uploadTotal) || 0),
          telemetryStale: status.telemetry_stale === true,
          telemetrySampledAt: Number(status.telemetry_sampled_at_ms) > 0 ? Number(status.telemetry_sampled_at_ms) : Number(previous.telemetrySampledAt) || 0,
          telemetryUpdatedAt: Number(status.telemetry_received_at_ms)
        } : {}),
        last_seen: lastSeen,
        updated_at: formatAgentTimestamp(lastSeen),
        last_error: String(status.last_error || '')
      });
      overview.value = withRemoteNodeCounts(current, nodes);
    };

    const startStaleStatusTimer = () => {
      if (staleStatusTimer !== null) return;
      staleStatusTimer = setInterval(() => {
        const now = Math.floor(serverNowSeconds());
        let statusChanged = false;
        agentEntries.value = agentEntries.value.map(item => {
          const age = now - (Number(item.last_seen) || 0);
          if (item.online && (age < 0 || age >= 90)) {
            statusChanged = true;
            return { ...item, online: false, mihomoRunning: false, mihomoApiHealthy: false, smartdnsRunning: false, smartdnsDNSHealthy: false, smartdnsDomesticListener: false, smartdnsDomesticReported: false, runtimeMessage: '运行状态已记录，但心跳已超时；当前 Mihomo 和 SmartDNS 状态未知' };
          }
          return item;
        });
        const current = overview.value || {};
        if (Array.isArray(current.remote_nodes)) {
          let changed = false;
          const nodes = current.remote_nodes.map(node => {
            const age = now - (Number(node.last_seen) || 0);
            if (node.online === true && (age < 0 || age >= 90)) {
              changed = true;
              return { ...node, online: false, healthy: false, mihomo_api_online: false, connections: 0, uploadSpeed: 0, downloadSpeed: 0 };
            }
            if (node.online === true && !isTelemetryFresh(node) &&
                (node.telemetryStale !== true || Number(node.connections) !== 0 ||
                 Number(node.uploadSpeed) !== 0 || Number(node.downloadSpeed) !== 0)) {
              changed = true;
              return { ...node, telemetryStale: true, connections: 0, uploadSpeed: 0, downloadSpeed: 0 };
            }
            return node;
          });
          if (changed) {
            statusChanged = true;
            overview.value = withRemoteNodeCounts(current, nodes);
          }
        }
        // A timeout mutation is newer than any list/overview request already in
        // flight. Invalidate both snapshots so they cannot resurrect stale online state.
        if (statusChanged) agentStatusRevision++;
      }, 5000);
    };

    const connectBrowserEvents = async () => {
      if (!token.value || browserEventsSocket || browserEventsStopped || browserEventsConnecting) return;
      browserEventsConnecting = true;
      const generation = ++browserEventsGeneration;
      realtimeStatus.value = 'connecting';
      try {
        const res = await api('/api/v1/events/ticket', { method: 'POST' });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.ticket) throw new Error(data.error || '获取实时通道授权失败');
        if (generation !== browserEventsGeneration || browserEventsStopped || !token.value) return;
        browserEventsConnecting = false;
        const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const socket = new WebSocket(scheme + '//' + window.location.host + '/api/v1/events/ws?ticket=' + encodeURIComponent(data.ticket));
        browserEventsSocket = socket;
        socket.onopen = () => {
          if (generation !== browserEventsGeneration || browserEventsStopped || !token.value || browserEventsSocket !== socket) {
            try { socket.close(); } catch (_) {}
            return;
          }
          realtimeStatus.value = 'connected';
          // A reconnect establishes a new event-stream epoch. Drop per-Agent
          // server timestamp watermarks so a server clock correction/restart
          // cannot make every new telemetry sample look older than the old socket.
          telemetryLastReceivedAt.clear();
          telemetryLastSeq.clear();
          telemetryLastRenderAt.clear();
          // Resync the full snapshot after every connect/reconnect; WebSocket events are deltas.
          loadAgentsData();
          loadOverview();
          // Preserve any already-issued device subscription URL across reconnects;
          // never rotate or reissue a bearer credential as a side effect of reconnect.
          if (String(selectedConfigNode.value || '').trim()) loadSettings();
        };
        socket.onmessage = (event) => {
          if (generation !== browserEventsGeneration || browserEventsStopped || !token.value || browserEventsSocket !== socket) return;
          // Resolve browser-originated control requests on the same primary WebSocket.
          let envelope;
          try { envelope = JSON.parse(event.data); } catch (_) { return; }
          if (envelope.type === 'request.result' && envelope.request_id) {
            const pending = browserWSRequests.get(envelope.request_id);
            if (pending) {
              browserWSRequests.delete(envelope.request_id);
              if (envelope.ok) pending.resolve(envelope);
              else {
                const error = new Error(envelope.error || '实时操作失败');
                if (Array.isArray(envelope.bound_nodes)) error.bound_nodes = envelope.bound_nodes;
                pending.reject(error);
              }
            }
            return;
          }
          let message;
          try { message = JSON.parse(event.data); } catch (_) { return; }
          if (message.type === 'agent.binding.revoked' && message.machine_code) {
            const revokedCode = String(message.machine_code);
            // Invalidate snapshots already in flight: an older agents.list.get
            // response must never resurrect a binding removed by this event.
            agentBindingRevision++;
            telemetryLastRenderAt.delete(revokedCode);
            telemetryLastReceivedAt.delete(revokedCode);
            telemetryLastSeq.delete(revokedCode);
            agentEntries.value = agentEntries.value.filter(item => item.code !== revokedCode);
            loadAgentsData();
            return;
          }
          if (message.type === 'agent.binding.updated') {
            // A registration/rebind event must invalidate older list snapshots
            // just like revocation; otherwise the newly authorized node can
            // remain absent until another manual refresh or reconnect.
            agentBindingRevision++;
            loadAgentsData();
            return;
          }
          if (message.type === 'agent.status.updated' && message.machine_code) {
            const code = String(message.machine_code);
            const status = message.status && typeof message.status === 'object' ? message.status : {};
            syncServerClock(message.server_time);
            const receivedAt = Number(message.last_seen) || Math.floor(serverNowSeconds());
            const currentEntry = agentEntries.value.find(item => item.code === code);
            const currentOverviewNode = (Array.isArray(overview.value.remote_nodes) ? overview.value.remote_nodes : [])
              .find(node => String(node.machine_code || '') === code);
            const latestKnownHeartbeat = Math.max(
              Number(currentEntry && currentEntry.last_seen) || 0,
              Number(currentOverviewNode && currentOverviewNode.last_seen) || 0
            );
            // WebSocket delivery can be delayed or reordered. Never let an older
            // authenticated heartbeat move this Agent's liveness backwards.
            if (receivedAt < latestKnownHeartbeat) return;
            agentStatusRevision++;
            // Live telemetry is authoritative per Agent; dashboard totals are
            // derived from all remote_nodes rather than whichever Agent reported last.
            updateDashboardAgentStatus(code, status, receivedAt);
            const index = agentEntries.value.findIndex(item => item.code === code);
            if (index >= 0) {
              const previous = agentEntries.value[index];
              const updated = {
                ...previous,
                online: true,
                last_seen: receivedAt,
                hostname: String(status.hostname || previous.hostname || ''),
                os: String(status.os || previous.os || ''),
                arch: String(status.arch || previous.arch || ''),
                runtimePlatformReported: typeof status.runtime_platform === 'string' && status.runtime_platform.trim() !== '',
                runtimePlatform: String(status.runtime_platform || previous.runtimePlatform || ''),
                tunSupportedReported: typeof status.tun_supported === 'boolean',
                tunSupported: typeof status.tun_supported === 'boolean' ? status.tun_supported : previous.tunSupported,
                mihomoRunning: status.mihomo_process_running === true || (status.mihomo_process_running === undefined && status.mihomo_healthy === true),
                mihomoApiHealthy: Object.prototype.hasOwnProperty.call(status, 'mihomo_api_healthy')
                  ? status.mihomo_api_healthy === true : status.mihomo_healthy === true,
                mihomoRuntimeRulesVerified: typeof status.mihomo_runtime_rules_verified === 'boolean' ? status.mihomo_runtime_rules_verified : null,
                mihomoRuntimeRulesReadback: typeof status.mihomo_runtime_rules_readback === 'boolean' ? status.mihomo_runtime_rules_readback : null,
                mihomoRuntimeConfigReadback: typeof status.mihomo_runtime_config_readback === 'boolean' ? status.mihomo_runtime_config_readback : null,
                runtimeConfigSHA256: typeof status.runtime_config_sha256 === 'string' ? status.runtime_config_sha256 : '',
                runtimeConfigGeneration: Number.isSafeInteger(status.runtime_config_generation) && status.runtime_config_generation > 0 ? status.runtime_config_generation : 0,
                mihomoVersion: normalizeMihomoVersion(status.mihomo_version || previous.mihomoVersion),
                smartdnsImageIncludedReported: typeof status.smartdns_image_included === 'boolean',
                smartdnsImageIncluded: status.smartdns_image_included === true,
                smartdnsCapabilityReported: typeof status.smartdns_available === 'boolean',
                smartdnsControlSupportedReported: typeof status.smartdns_control_supported === 'boolean',
                smartdnsControlSupported: status.smartdns_control_supported === true,
                smartdnsRunningReported: typeof status.smartdns_running === 'boolean',
                smartdnsBinaryAvailable: status.smartdns_available === true,
                smartdnsAvailable: status.smartdns_available === true && status.smartdns_control_supported === true,
                smartdnsEnabledReported: typeof status.smartdns_enabled === 'boolean',
                smartdnsEnabled: status.smartdns_enabled === true,
                smartdnsDesiredEnabled: previous.smartdnsDesiredEnabled,
                smartdnsStatePending: typeof status.smartdns_enabled === 'boolean' && typeof previous.smartdnsDesiredEnabled === 'boolean' && status.smartdns_enabled !== previous.smartdnsDesiredEnabled,
                smartdnsRunning: status.smartdns_running === true,
                smartdnsDomesticListener: status.smartdns_domestic_listener === true,
                smartdnsDomesticReported: typeof status.smartdns_domestic_listener === 'boolean',
                smartdnsDNSHealthy: status.smartdns_dns_healthy === true,
                smartdnsDNSHealthReported: typeof status.smartdns_dns_healthy === 'boolean',
                smartdnsDNSDegraded: status.smartdns_dns_degraded === true,
                smartdnsLastError: String(status.smartdns_last_error || ''),
                smartdnsVersion: String(status.smartdns_version || ''),
                smartdnsConfigHash: String(status.smartdns_config_sha256 || ''),
                // Heartbeats carry the Agent's cached telemetry snapshot, but do not
                // have the server receive timestamp required to establish freshness.
                // Only agent.telemetry.updated may advance these displayed metrics.
                runtimeReported: true,
                lastError: String(status.last_error || ''),
                runtimeMessage: status.mihomo_process_running === true && status.mihomo_api_healthy !== true && status.mihomo_healthy !== true
                  ? String(status.last_error || 'Mihomo 进程运行中，但 API 健康检查未通过')
                  : ((status.mihomo_api_healthy === true || status.mihomo_healthy === true) ? '' : String(status.last_error || 'Agent 已连接，但 Mihomo API 健康检查未通过')),
                updated_at: formatAgentTimestamp(receivedAt)
              };
              agentEntries.value.splice(index, 1, updated);
            } else {
              loadAgentsData();
            }
          } else if (message.type === 'agent.telemetry.updated' && message.machine_code) {
            const code = String(message.machine_code);
            const status = message.status && typeof message.status === 'object' ? message.status : {};
            const receivedAt = Number(message.received_at_ms);
            // The server receive timestamp is part of the telemetry event contract.
            // Do not substitute the browser clock: that can disguise malformed
            // events and poison per-Agent ordering when the clocks differ.
            if (!Number.isFinite(receivedAt) || receivedAt <= 0) return;
            const eventSeq = Number(message.event_seq);
            if (!Number.isSafeInteger(eventSeq) || eventSeq <= 0) return;
            const lastEventSeq = telemetryLastSeq.get(code) || 0;
            if (eventSeq <= lastEventSeq) return;
            // Advance the ordering watermark before render throttling. A newer
            // event may be intentionally skipped for UI performance; older events
            // arriving later must still be rejected rather than rolling metrics back.
            telemetryLastSeq.set(code, eventSeq);
            // Throttle rendering with the browser's local clock, independent of
            // server wall-clock corrections.
            const renderedAt = Date.now();
            if (renderedAt - (telemetryLastRenderAt.get(code) || 0) < 450) return;
            telemetryLastReceivedAt.set(code, receivedAt);
            telemetryLastRenderAt.set(code, renderedAt);
            const remoteNodes = Array.isArray(overview.value.remote_nodes) ? overview.value.remote_nodes.slice() : [];
            const remoteIndex = remoteNodes.findIndex(node => String(node.machine_code || '') === code);
            const index = agentEntries.value.findIndex(item => item.code === code);
            if (remoteIndex >= 0 || index >= 0) {
              // Invalidate any in-flight Agent list snapshot even when this
              // telemetry event only updates agentEntries (not overview).
              agentStatusRevision++;
            }
            if (remoteIndex >= 0) {
              const previousNode = remoteNodes[remoteIndex];
              remoteNodes.splice(remoteIndex, 1, {
                ...previousNode,
                // Telemetry refreshes the displayed last-report time, but never
                // changes Agent liveness or the authenticated heartbeat timestamp.
                ...normalizeTelemetryFields(status, receivedAt, previousNode.telemetrySampledAt),
                updated_at: formatAgentTimestamp(Math.floor(receivedAt / 1000))
              });
              overview.value = { ...overview.value, remote_nodes: remoteNodes };
            } else if (!overviewResyncRequested) {
              // A telemetry frame can race the first overview snapshot after reconnect.
              // Coalesce unknown-node resyncs instead of issuing a request every 450ms.
              overviewResyncRequested = true;
              loadOverview().finally(() => { overviewResyncRequested = false; });
            }
            if (index >= 0) {
              const previous = agentEntries.value[index];
              agentEntries.value.splice(index, 1, {
                ...previous,
                ...normalizeTelemetryFields(status, receivedAt, previous.telemetrySampledAt),
                updated_at: formatAgentTimestamp(Math.floor(receivedAt / 1000))
              });
            } else {
              loadAgentsData();
            }
          } else if ((message.type === 'agent.command.updated' || message.type === 'agent.command.queued') && message.machine_code) {
            const code = String(message.machine_code);
            // Command events also mutate fields returned by agents.list.get.
            // Invalidate snapshots already in flight so they cannot erase a
            // newer queued/success/failed result from the live event stream.
            agentStatusRevision++;
            const index = agentEntries.value.findIndex(item => item.code === code);
            if (index >= 0) {
              const previous = agentEntries.value[index];
              const queued = message.type === 'agent.command.queued';
              const commandID = String(message.command_id || '');
              const eventAtMs = Number(message.at_ms) || (Number(message.at) > 0 ? Number(message.at) * 1000 : Date.now());
              const previousAtMs = Number(previous.lastCommandAtMs)
                || (Number(previous.lastCommandAt) > 0 ? Number(previous.lastCommandAt) * 1000 : 0);
              // Command events may be delayed or reordered. Keep the newest
              // server event, and never let a duplicate queued event downgrade
              // the terminal result for the same command ID.
              if (eventAtMs < previousAtMs ||
                  (queued && commandID && commandID === String(previous.lastCommandId || '')
                    && previous.lastCommandStatus && previous.lastCommandStatus !== 'queued')) return;
              const pending = previous.pendingCommand && typeof previous.pendingCommand === 'object'
                ? previous.pendingCommand : null;
              const pendingID = String(pending && pending.id || '');
              const matchesPending = Boolean(pending && (!commandID || !pendingID || pendingID === commandID));
              const commandType = String(message.command_type || (pending && pending.type) || '');
              const commandStatus = queued ? 'queued' : String(message.status || 'unknown');
              const pendingCommand = queued
                ? { ...(pending || {}), id: commandID || pendingID, type: commandType || (pending && pending.type) || '', ...(typeof message.enabled === 'boolean' ? { enabled: message.enabled } : {}) }
                : (matchesPending ? null : pending);
              const commandResult = queued ? previous.commandResult : (matchesPending ? {
                type: commandType,
                status: commandStatus,
                message: String(message.message || ''),
                commandId: commandID,
                updated_at: Math.floor(eventAtMs / 1000)
              } : previous.commandResult);
              const desiredSmartDNSEnabled = pending && typeof pending.enabled === 'boolean' ? pending.enabled : null;
              const smartDNSCommandSucceeded = !queued && matchesPending
                && commandStatus === 'success' && commandType === 'set_smartdns_enabled'
                && typeof desiredSmartDNSEnabled === 'boolean';
              const smartDNSCommandFailed = !queued && matchesPending
                && commandType === 'set_smartdns_enabled' && commandStatus !== 'success';
              const requestedSmartDNSEnabled = queued && commandType === 'set_smartdns_enabled'
                && typeof message.enabled === 'boolean' ? message.enabled : null;
              agentEntries.value.splice(index, 1, {
                ...previous,
                pendingCommand,
                commandResult,
                smartdnsEnabled: smartDNSCommandSucceeded ? desiredSmartDNSEnabled : previous.smartdnsEnabled,
                smartdnsEnabledReported: smartDNSCommandSucceeded ? true : previous.smartdnsEnabledReported,
                smartdnsDesiredEnabled: requestedSmartDNSEnabled !== null ? requestedSmartDNSEnabled
                  : (smartDNSCommandSucceeded ? desiredSmartDNSEnabled : (smartDNSCommandFailed ? (previous.smartdnsEnabledReported ? previous.smartdnsEnabled : null) : previous.smartdnsDesiredEnabled)),
                smartdnsStatePending: requestedSmartDNSEnabled !== null ? requestedSmartDNSEnabled !== previous.smartdnsEnabled
                  : (smartDNSCommandSucceeded || smartDNSCommandFailed ? false : previous.smartdnsStatePending),
                lastCommandId: commandID || previous.lastCommandId || '',
                lastCommandStatus: commandStatus,
                lastCommandMessage: queued ? ('命令已排队' + (message.version ? '：' + message.version : '')) : String(message.message || ''),
                lastCommandAt: Math.floor(eventAtMs / 1000),
                lastCommandAtMs: eventAtMs
              });
            }
            // A successful SmartDNS read persists the Agent's disk YAML before
            // this event is published. Refresh the saved snapshot without queuing
            // another read command (which would create a read/refresh loop).
            if (message.type === 'agent.command.updated'
                && message.status === 'success'
                && page.value === 'device-detail'
                && String(selectedConfigNode.value || '').trim() === code) {
              loadSmartDNSSavedConfigAfterCommand(code);
            }
          }
        };
        socket.onerror = () => { try { socket.close(); } catch (_) {} };
        socket.onclose = () => {
          if (generation !== browserEventsGeneration) return;
          const wasCurrentSocket = browserEventsSocket === socket;
          if (wasCurrentSocket) {
            browserEventsSocket = null;
            // Fail pending requests immediately instead of making each caller wait
            // for its 15-second timeout. The server may have completed a write
            // before the reply was lost, so callers must treat the outcome as unknown.
            rejectPendingBrowserWSRequests('实时通道已断开，操作结果未确认；请刷新状态后再决定是否重试');
          }
          if (!wasCurrentSocket || browserEventsStopped || !token.value) return;
          realtimeStatus.value = 'reconnecting';
          browserEventsRetryTimer = setTimeout(() => {
            browserEventsRetryTimer = null;
            connectBrowserEvents();
          }, 3000);
        };
      } catch (e) {
        if (generation !== browserEventsGeneration) return;
        browserEventsConnecting = false;
        if (browserEventsStopped || !token.value) {
          realtimeStatus.value = 'disconnected';
          return;
        }
        realtimeStatus.value = 'reconnecting';
        if (!browserEventsStopped && token.value) {
          browserEventsRetryTimer = setTimeout(() => {
            browserEventsRetryTimer = null;
            connectBrowserEvents();
          }, 3000);
        }
      }
    };

    const logout = () => {
      stopBrowserEvents();
      localStorage.removeItem('s5m_next_token');
      localStorage.removeItem('s5m_next_user');
      token.value = ''; currentUser.value = ''; loginPass.value = ''; pwdForceRequired.value = false; pwdDialog.value = false;
    };

    const handleLoginEnter = (event) => {
      // Chinese/Japanese IMEs emit Enter to commit the composition. Never submit while composing.
      if (event && (event.isComposing || event.keyCode === 229 || event.which === 229)) return;
      doLogin();
    };

    const resetPwdForm = () => { pwdForm.old = ''; pwdForm.new = ''; pwdForm.confirm = ''; };
    const handleUserMenu = (command) => {
      if (command === 'password') { resetPwdForm(); pwdDialog.value = true; }
      if (command === 'logout') logout();
    };
    const changeAdminPassword = async () => {
      if (!pwdForm.old) return showMsg('请输入当前密码', 'warning');
      if (pwdForm.new.length < 12) return showMsg('新密码至少 12 位', 'warning');
      if (pwdForm.new !== pwdForm.confirm) return showMsg('两次输入的新密码不一致', 'warning');
      if (pwdForm.old === pwdForm.new) return showMsg('新密码不能与当前密码相同', 'warning');
      pwdSaving.value = true;
      try {
        const res = await fetch('/api/v1/auth/password', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token.value },
          body: JSON.stringify({ old: pwdForm.old, new: pwdForm.new })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || '修改密码失败');
        showMsg(data.message || '管理员密码已更新，请重新登录', 'success');
        pwdDialog.value = false;
        pwdForceRequired.value = false;
        resetPwdForm();
        logout();
      } catch (e) { showMsg(e.message || '修改密码失败', 'error'); }
      finally { pwdSaving.value = false; }
    };

    const doLogin = async () => {
      if (!loginUser.value || !loginPass.value) return showMsg('请输入账号密码', 'warning');
      loggingIn.value = true;
      try {
        const res = await fetch('/api/v1/auth/login', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: loginUser.value, password: loginPass.value })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.token) {
          localStorage.setItem('s5m_next_token', data.token);
          localStorage.setItem('s5m_next_user', data.user.username || loginUser.value);
          token.value = data.token; currentUser.value = data.user.username || loginUser.value;
          const mustChangePassword = data.user.must_change_password === true;
          pwdForceRequired.value = mustChangePassword;
          if (mustChangePassword) {
            resetPwdForm();
            pwdForm.old = loginPass.value;
            pwdDialog.value = true;
            showMsg('首次登录安全要求：请先修改初始管理员密码。', 'warning');
          }
          loginPass.value = '';
          browserEventsStopped = false;
          page.value = 'dashboard';
          if (!mustChangePassword) {
            startStaleStatusTimer();
            connectBrowserEvents();
          }
        } else { showMsg(data.error || data.message || '账号或密码错误', 'error'); }
      } catch (e) { showMsg('网络错误', 'error'); }
      loggingIn.value = false;
    };

    const PAGES = ['dashboard','proxies','instances','device-detail','system'];
    const switchPage = (v) => {
      if (!PAGES.includes(v)) v = 'dashboard';
      page.value = v;
      if (v === 'dashboard') loadOverview();
      if (v === 'proxies') { loadProxies(); loadAgentsData(); }
      if (v === 'instances') { loadAgentsData(); loadProxies(); }
      if (v === 'device-detail') { loadAgentsData(); loadSettings(); loadProxies(); }
      if (v === 'system') { loadSystemLogs(); }
    };

    const loadOverview = async () => {
      // The dashboard uses the authenticated browser WebSocket as its primary
      // data channel. Do not silently fall back to repeated HTTP requests.
      // A heartbeat event may arrive while this snapshot is in flight; never
      // let that older snapshot overwrite the newer live node status.
      const statusRevision = agentStatusRevision;
      try {
        const data = await sendBrowserWSControl({ type: 'monitor.overview.get' });
        const snapshot = data.data || {};
        syncServerClock(snapshot.server_time);
        if (statusRevision === agentStatusRevision) {
          overview.value = snapshot;
        }
      } catch (e) {
        console.warn('通过实时通道读取仪表盘概览失败', e);
      }

      // Remote Agent telemetry events continuously update remote_nodes.
    };

    const loadSystemLogs = async () => {
      loadingSystemLogs.value = true;
      try {
        const result = await sendBrowserWSControl({ type: 'system.logs.get' });
        const data = result.data || {};
        systemLogs.value = data.logs || '';
      } catch (e) {
        showMsg(e.message || '读取系统日志失败', 'error');
      } finally {
        loadingSystemLogs.value = false;
      }
    };

    const downloadBackup = async () => {
      try {
        const res = await fetch('/api/v1/backup', { headers: authHeaders() });
        if (res.status === 401) { logout(); throw new Error('登录已失效'); }
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          throw new Error(data.error || data.message || ('HTTP ' + res.status));
        }
        const blob = await res.blob();
        const objectUrl = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = objectUrl;
        link.download = 's5m_postgres_backup.dump';
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(objectUrl);
        showMsg('数据库备份已开始下载', 'success');
      } catch (e) {
        showMsg(e.message || '下载备份失败', 'error');
      }
    };

    const restoreBackup = async (event) => {
      const file = event && event.target && event.target.files && event.target.files[0];
      if (!file) return;
      // Reset the input so the same file can be selected again after an error.
      event.target.value = '';
      if (file.size <= 0 || file.size > 128 * 1024 * 1024) {
        showMsg('备份文件为空或超过 128 MiB 限制', 'warning');
        return;
      }
      try {
        await ElementPlus.ElMessageBox.confirm(
          '恢复数据库会覆盖当前代理、节点、设置和任务数据。请先下载当前备份；恢复后需要重新登录。',
          '确认恢复数据库',
          { type: 'warning', confirmButtonText: '确认恢复', cancelButtonText: '取消' }
        );
      } catch (_) {
        return;
      }
      restoringBackup.value = true;
      try {
        const form = new FormData();
        form.append('file', file, file.name);
        const res = await api('/api/v1/restore', { method: 'POST', body: form });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || data.message || ('HTTP ' + res.status));
        showMsg(data.message || '数据库恢复请求已完成，请重新登录并检查数据', 'success');
        logout();
      } catch (e) {
        showMsg(e.message || '恢复数据库失败', 'error');
      } finally {
        restoringBackup.value = false;
      }
    };

    const loadProxies = async () => {
      loadingProxies.value = true;
      try {
        const result = await sendBrowserWSControl({ type: 'proxies.list.get' });
        proxies.value = Array.isArray(result.data) ? result.data : [];
      } catch (e) { console.warn(e); }
      finally {
        loadingProxies.value = false;
        // 删除分组最后一个代理后回到“全部”；Agent 注册记录不会被删除。
        if (activeGroup.value !== 'ALL' && activeGroup.value !== 'UNBOUND' &&
            !proxies.value.some(p => p.machine_code === activeGroup.value)) activeGroup.value = 'ALL';
      }
    };

    const openCreateProxy = () => {
      Object.assign(proxyForm, { id: 0, name: '', type: 'socks5', server: '', port: 1080, machine_code: '', source_cidr: '0.0.0.0/0', enabled: true, username: '', password: '', extra_json: '{}' });
      // 如果当前正在看某个机器的分组，默认绑定该机器
      if (activeGroup.value !== 'ALL' && activeGroup.value !== 'UNBOUND') {
        proxyForm.machine_code = activeGroup.value;
      }
      proxyDialog.value = true;
    };

    const openEditProxy = (row) => {
      const extra = row.extra && typeof row.extra === 'object' && !Array.isArray(row.extra) ? row.extra : {};
      Object.assign(proxyForm, {
        id: row.id || 0, name: row.name || row.proxy_name || '',
        type: row.type || row.proxy_type || 'socks5',
        server: row.server || '', port: row.port || 1080, machine_code: row.machine_code || '',
        source_cidr: row.source_cidr || '0.0.0.0/0',
        enabled: row.enabled === true || row.enabled === 1,
        username: extra.username || '', password: extra.password || '',
        extra_json: JSON.stringify(extra, null, 2)
      });
      proxyDialog.value = true;
    };

    const saveProxy = async () => {
      if (!proxyForm.name || !proxyForm.server || !proxyForm.port) return showMsg('请填写名称/服务器/端口', 'warning');
      savingProxy.value = true;
      try {
        const isEdit = proxyForm.id > 0;
        const url = isEdit ? ('/api/v1/proxies/' + proxyForm.id) : '/api/v1/proxies';
        let extra;
        try {
          extra = JSON.parse(proxyForm.extra_json || '{}');
        } catch (_) {
          showMsg('高级参数 JSON 格式无效，请检查后再保存', 'warning');
          savingProxy.value = false;
          return;
        }
        if (!extra || typeof extra !== 'object' || Array.isArray(extra)) {
          showMsg('高级参数必须是 JSON 对象，例如 {"uuid":"..."}', 'warning');
          savingProxy.value = false;
          return;
        }
        // Non-empty credential fields override JSON; empty inputs never silently erase
        // existing credentials while editing unrelated properties.
        if (proxyForm.username) extra.username = proxyForm.username;
        if (proxyForm.password) extra.password = proxyForm.password;

        await sendBrowserWSControl({
          type: 'proxy.save',
          proxy_id: isEdit ? String(proxyForm.id) : '',
          proxy: {
            name: proxyForm.name, type: proxyForm.type, server: proxyForm.server, port: proxyForm.port,
            machine_code: proxyForm.machine_code, source_cidr: proxyForm.source_cidr || '0.0.0.0/0',
            enabled: Boolean(proxyForm.enabled), extra: extra
          }
        });
        proxyDialog.value = false;
        await loadProxies();
        showMsg('保存成功', 'success');
      } catch (e) {
        const message = e.message || '网络错误';
        // Proxy persistence may succeed even when downstream node sync fails.
        if (message.includes('同步失败') || message.includes('已保存') || message.includes('已更新')) {
          proxyDialog.value = false;
          await loadProxies();
          showMsg('代理数据已保存，但节点配置同步失败：' + message + '。请检查节点状态后重试同步。', 'warning');
        } else {
          showMsg(message, 'error');
        }
      }
      savingProxy.value = false;
    };

    const visibleProxyIds = () => new Set(filteredProxies.value.map(row => Number(row.id)).filter(id => Number.isInteger(id) && id > 0));
    const onProxySelectionChange = (rows) => {
      const visibleIds = visibleProxyIds();
      const next = new Set(selectedProxyIds.value.filter(id => !visibleIds.has(Number(id))));
      (rows || []).forEach(row => {
        const id = Number(row.id);
        if (Number.isInteger(id) && id > 0) next.add(id);
      });
      selectedProxyIds.value = Array.from(next);
    };
    const syncDesktopProxySelection = () => {
      nextTick(() => {
        const table = proxyTableRef.value;
        if (!table) return;
        table.clearSelection();
        const selected = new Set(selectedProxyIds.value.map(Number));
        filteredProxies.value.forEach(row => {
          if (selected.has(Number(row.id))) table.toggleRowSelection(row, true);
        });
      });
    };
    const toggleSelectAllFilteredProxies = () => {
      const visibleIds = visibleProxyIds();
      const next = new Set(selectedProxyIds.value);
      const shouldSelect = !allFilteredProxiesSelected.value;
      visibleIds.forEach(id => shouldSelect ? next.add(id) : next.delete(id));
      selectedProxyIds.value = Array.from(next);
      syncDesktopProxySelection();
    };
    const toggleMobileProxySelection = (id, checked) => {
      const next = new Set(selectedProxyIds.value);
      if (checked) next.add(Number(id)); else next.delete(Number(id));
      selectedProxyIds.value = Array.from(next);
      // Mobile cards own their checkbox state; syncing the hidden desktop table
      // fires selection-change and clears the shared IDs on narrow viewports.
    };
    const bulkDeleteProxies = async () => {
      const ids = selectedProxyIds.value.slice();
      if (!ids.length || bulkProxyBusy.value) return;
      try { await ElementPlus.ElMessageBox.confirm('确定批量删除已选择的 ' + ids.length + ' 个代理？删除后会从所属设备配置中同步移除。', '确认批量删除', { type: 'warning', confirmButtonText: '删除 ' + ids.length + ' 个', cancelButtonText: '取消' }); }
      catch (_) { return; }
      bulkProxyBusy.value = true;
      try {
        const response = await api('/api/v1/proxies/bulk-delete', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ids }) });
        if (!response.ok) throw new Error(await parseErr(response));
        const data = await response.json();
        selectedProxyIds.value = [];
        await loadProxies();
        showMsg(data.message || ('已删除 ' + (data.deleted || ids.length) + ' 个代理'), 'success');
      } catch (e) {
        const message = e.message || '批量删除失败';
        if (message.includes('已批量删除')) { selectedProxyIds.value = []; await loadProxies(); showMsg(message + '，请进入设备详情的“Mihomo 配置”页检查当前设备配置。', 'warning'); }
        else showMsg(message, 'error');
      } finally { bulkProxyBusy.value = false; }
    };
    const bulkBindProxies = async () => {
      const ids = selectedProxyIds.value.slice();
      const machineCode = String(bulkMachineCode.value || '').trim();
      if (!ids.length) return showMsg('请先选择代理', 'warning');
      if (!machineCode) return showMsg('请先选择目标设备', 'warning');
      if (bulkProxyBusy.value) return;
      bulkProxyBusy.value = true;
      try {
        const response = await api('/api/v1/proxies/bulk-bind', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ids, machine_code: machineCode }) });
        if (!response.ok) throw new Error(await parseErr(response));
        const data = await response.json();
        selectedProxyIds.value = [];
        await loadProxies();
        showMsg(data.message || ('已将 ' + ids.length + ' 个代理绑定到设备 ' + machineCode), 'success');
      } catch (e) {
        const message = e.message || '批量关联失败';
        if (message.includes('已关联')) { selectedProxyIds.value = []; await loadProxies(); showMsg(message + '，请进入设备详情的“Mihomo 配置”页检查当前设备配置。', 'warning'); }
        else showMsg(message, 'error');
      } finally { bulkProxyBusy.value = false; }
    };

    const deleteProxy = async (row) => {
      if (!row.id) return showMsg('该代理资源无 ID，无法删除', 'warning');
      if (!confirm('确定删除代理资源 "' + (row.name || row.proxy_name || row.id) + '" ？')) return;
      try {
        await sendBrowserWSControl({ type: 'proxy.delete', proxy_id: String(row.id) });
        // Reflect the committed deletion immediately, then reload the authoritative list.
        proxies.value = proxies.value.filter(p => String(p.id) !== String(row.id));
        await loadProxies();
        showMsg('已删除', 'success');
      } catch (e) {
        const message = e.message || '删除失败';
        // The backend may commit the delete before reporting a node-sync failure.
        if (message.includes('代理已删除')) {
          proxies.value = proxies.value.filter(p => String(p.id) !== String(row.id));
          await loadProxies();
          showMsg(message + '。请进入节点设备详情的“Mihomo 配置”页检查当前设备配置。', 'warning');
          return;
        }
        showMsg(message, 'error');
      }
    };

    const findProxyArray = (obj) => {
      if (Array.isArray(obj)) {
        if (obj.length > 0 && typeof obj[0] === 'object' && (obj[0].server || obj[0].address)) return obj;
        for (let item of obj) { const res = findProxyArray(item); if (res) return res; }
      } else if (obj !== null && typeof obj === 'object') {
        for (let key of ['proxies', 'nodes', 'servers', 'list', 'items', 'data']) {
          if (obj[key]) { const res = findProxyArray(obj[key]); if (res) return res; }
        }
        for (let key in obj) { if (Object.prototype.hasOwnProperty.call(obj, key)) { const res = findProxyArray(obj[key]); if (res) return res; } }
      }
      return null;
    };

    const v2rayNOutboundLinks = (root) => {
      const candidates = [];
      const walk = (value) => {
        if (!value || typeof value !== 'object') return;
        if (Array.isArray(value)) { value.forEach(walk); return; }
        if (Array.isArray(value.outbounds)) candidates.push(...value.outbounds);
        for (const child of Object.values(value)) if (child && typeof child === 'object') walk(child);
      };
      walk(root);
      // Older v2rayN exports use a root-level servers[] array with address/id
      // and omit both protocol and outbounds. Normalize that schema to the
      // same outbound converter so uploads and server-side imports agree.
      if (!candidates.length && root && !Array.isArray(root) && Array.isArray(root.servers)) {
        for (const server of root.servers) {
          if (!server || typeof server !== 'object') continue;
          const id = String(server.id || server.uuid || '').trim();
          const address = String(server.address || server.server || '').trim();
          const port = Number(server.port || server.server_port || 0);
          if (!id || !address || !Number.isInteger(port) || port < 1 || port > 65535) continue;
          const network = String(server.network || server.net || 'tcp').toLowerCase();
          const user = { id, alterId: server.alterId ?? server.aid ?? 0, security: server.security || server.cipher || 'auto' };
          const streamSettings = { network };
          if (network === 'ws') {
            streamSettings.wsSettings = { path: String(server.path || ''), headers: server.host ? { Host: String(server.host) } : {} };
          } else if (network === 'grpc') {
            streamSettings.grpcSettings = { serviceName: String(server.serviceName || server.path || '') };
          }
          candidates.push({
            tag: String(server.remarks || server.remark || server.name || ''),
            protocol: 'vmess',
            settings: { vnext: [{ address, port, users: [user] }] },
            streamSettings
          });
        }
      }
      const links = [];
      for (const [index, outbound] of candidates.entries()) {
        const protocol = String(outbound.protocol || outbound.type || '').toLowerCase();
        if (!['vmess', 'vless', 'trojan', 'shadowsocks', 'socks', 'http'].includes(protocol)) continue;
        const settings = outbound.settings || {};
        const endpoint = (settings.vnext || [])[0] || (settings.servers || [])[0] || {};
        const user = (endpoint.users || [])[0] || {};
        const server = String(endpoint.address || endpoint.server || '').trim();
        const port = Number(endpoint.port || 0);
        if (!server || !Number.isInteger(port) || port < 1 || port > 65535) continue;
        const host = server.includes(':') && !server.startsWith('[') ? '[' + server + ']' : server;
        const name = String(outbound.tag || outbound.name || `节点-${index + 1}`).replace(/[\\r\\n#]/g, ' ');
        const stream = outbound.streamSettings || {};
        const network = String(stream.network || 'tcp').toLowerCase();
        const security = String(stream.security || '').toLowerCase();
        const tls = stream.tlsSettings || {};
        const reality = stream.realitySettings || {};
        const sni = String(tls.serverName || reality.serverName || '');
        const query = new URLSearchParams();
        if (network) query.set('type', network);
        if (security === 'tls' || security === 'reality') query.set('security', security);
        if (sni) query.set('sni', sni);
        if (tls.fingerprint || reality.fingerprint) query.set('fp', tls.fingerprint || reality.fingerprint);
        if (user.flow) query.set('flow', user.flow);
        if (network === 'ws') {
          const ws = stream.wsSettings || {};
          if (ws.path) query.set('path', ws.path);
          const host = ws.headers && (ws.headers.Host || ws.headers.host);
          if (host) query.set('host', host);
        } else if (network === 'grpc') {
          const grpc = stream.grpcSettings || {};
          if (grpc.serviceName) query.set('serviceName', grpc.serviceName);
        }
        const fragment = encodeURIComponent(name);
        if (protocol === 'vmess') {
          const ws = stream.wsSettings || {};
          const tcpHeader = (stream.tcpSettings || {}).header || {};
          const tcpRequest = tcpHeader.request || {};
          const tcpHeaders = tcpRequest.headers || {};
          const tcpHost = tcpHeaders.Host || tcpHeaders.host || [];
          const grpc = stream.grpcSettings || {};
          const alpn = Array.isArray(tls.alpn) ? tls.alpn.join(',') : String(tls.alpn || '');
          const fingerprint = String(tls.fingerprint || '');
          const vmess = {
            v: '2', ps: name, add: server, port: String(port),
            id: String(user.id || ''), aid: String(user.alterId ?? 0),
            scy: String(user.security || 'auto'), net: network,
            type: String(tcpHeader.type || 'none'),
            tls: security === 'tls' ? 'tls' : '', sni,
            host: String(ws.headers?.Host || ws.headers?.host || tcpHost[0] || ''),
            path: String(ws.path || (Array.isArray(tcpRequest.path) ? tcpRequest.path[0] : tcpRequest.path) || grpc.serviceName || ''),
            alpn, fp: fingerprint
          };
          if (!vmess.id) continue;
          links.push('vmess://' + btoa(unescape(encodeURIComponent(JSON.stringify(vmess)))));
        } else if (protocol === 'vless') {
          const id = String(user.id || '');
          if (!id) continue;
          if (security === 'reality') {
            if (reality.publicKey) query.set('pbk', reality.publicKey);
            if (reality.shortId) query.set('sid', reality.shortId);
          }
          links.push('vless://' + encodeURIComponent(id) + '@' + host + ':' + port + '?' + query.toString() + '#' + fragment);
        } else if (protocol === 'trojan') {
          const password = String(endpoint.password || '');
          if (!password) continue;
          links.push('trojan://' + encodeURIComponent(password) + '@' + host + ':' + port + '?' + query.toString() + '#' + fragment);
        } else if (protocol === 'shadowsocks') {
          const method = String(endpoint.method || '');
          const password = String(endpoint.password || '');
          if (!method || !password) continue;
          const auth = btoa(unescape(encodeURIComponent(method + ':' + password)));
          links.push('ss://' + auth + '@' + host + ':' + port + '#' + fragment);
        } else {
          const users = endpoint.users || [];
          const auth = users[0] ? encodeURIComponent(String(users[0].user || '')) + ':' + encodeURIComponent(String(users[0].pass || '')) + '@' : '';
          links.push((protocol === 'socks' ? 'socks5' : 'http') + '://' + auth + host + ':' + port + '#' + fragment);
        }
      }
      return links;
    };

    const handleFileUpload = (e) => {
      const file = e.target.files[0]; if (!file) return;
      const reader = new FileReader();
      reader.onload = (evt) => {
        const content = evt.target.result;
        if (file.name.toLowerCase().endsWith('.json')) {
          try {
            const parsedJSON = JSON.parse(content);
            const v2rayLinks = v2rayNOutboundLinks(parsedJSON);
            if (v2rayLinks.length) {
              importText.value = v2rayLinks.join('\n');
              showMsg(`识别到 V2RayN/V2Ray 配置，成功解析 ${v2rayLinks.length} 个出站节点`, 'success');
              return;
            }
            const arr = findProxyArray(parsedJSON);
            if (!arr || !arr.length) throw new Error('找不到包含 server/address 的节点数组');
            const inheritedProtocol = String(parsedJSON && !Array.isArray(parsedJSON) ? (parsedJSON.protocol || parsedJSON.type || parsedJSON.scheme || '') : '').trim().toLowerCase();
            const lines = arr.map((item, index) => {
              const name = String(item.name || item.remark || item.remarks || item.proxy_name || item.ps || `节点-${index + 1}`).trim().replace(/[\r\n#]/g, ' ');
              const directURI = String(item.uri || item.url || item.link || item.proxy || item.vmess_link || item.vmessLink || '').trim();
              if (directURI && /^(socks5|socks|http|https|ss|vmess|vless|trojan):\/\//i.test(directURI)) {
                return directURI.includes('#') ? directURI : directURI + '#' + encodeURIComponent(name);
              }
              let type = String(item.type || item.protocol || item.scheme || item.configType || item.config_type || item.protocolType || inheritedProtocol || '').trim().toLowerCase();
              // Legacy v2rayN export: {version, remarks, servers:[{address,port,id,alterId,security,network,path}]}
              // does not declare a protocol. An id plus VMess transport fields identifies VMess.
              if (!type && (item.id || item.uuid) && (item.alterId !== undefined || item.aid !== undefined || item.network || item.net)) type = 'vmess';
              if (type === 'socks') type = 'socks5';
              if (type === 'https') type = 'http';
              const server = String(item.server || item.address || item.host || item.add || '').trim();
              const port = Number(item.port || item.server_port || item.serverPort || 0);
              if (!server || !Number.isInteger(port) || port < 1 || port > 65535) return '';
              if (!['socks5', 'socks', 'http', 'https', 'ss', 'vmess', 'vless', 'trojan'].includes(type)) return '';
              const host = server.includes(':') && !server.startsWith('[') ? '[' + server + ']' : server;
              const fragment = encodeURIComponent(name);
              const username = item.username == null ? '' : String(item.username);
              const password = item.password == null ? '' : String(item.password);
              const tls = item.tls === true || String(item.tls).toLowerCase() === 'true' || ['tls', 'reality'].includes(String(item.security || item.streamSecurity || '').toLowerCase());
              if (type === 'vmess') {
                const ws = item['ws-opts'] || item.wsOpts || {};
                const headers = ws.headers || {};
                const uuid = String(item.uuid || item.id || '');
                if (!uuid) return '';
                const vmess = {
                  v: '2', ps: name, add: server, port: String(port),
                  id: uuid, aid: String(item.alterId ?? item.aid ?? 0),
                  scy: String(item.cipher || item.scy || (['tls', 'reality'].includes(String(item.security || '').toLowerCase()) ? 'auto' : (item.security || 'auto'))),
                  net: String(item.network || item.net || 'tcp'),
                  type: String(item.headerType || 'none'),
                  tls: tls ? 'tls' : '',
                  sni: String(item.servername || item.sni || ''),
                  host: String(headers.Host || headers.host || item.host || item.requestHost || ''),
                  path: String(ws.path || item.path || '')
                };
                const encoded = btoa(unescape(encodeURIComponent(JSON.stringify(vmess))));
                return 'vmess://' + encoded;
              }
              if (type === 'ss') {
                const cipher = String(item.cipher || item.method || '');
                if (!cipher || !password) return '';
                const auth = btoa(unescape(encodeURIComponent(cipher + ':' + password)));
                return 'ss://' + auth + '@' + host + ':' + port + '#' + fragment;
              }
              const query = new URLSearchParams();
              const network = String(item.network || item.net || '');
              if (network) query.set('type', network);
              if (tls) query.set('security', item.security || item.streamSecurity || 'tls');
              const sni = String(item.servername || item.sni || '');
              if (sni) query.set('sni', sni);
              const publicKey = String(item.publicKey || item.public_key || item.pbk || '');
              const shortId = String(item.shortId || item.short_id || item.sid || '');
              const fingerprint = String(item.fingerprint || item.fp || '');
              if (publicKey) query.set('pbk', publicKey);
              if (shortId) query.set('sid', shortId);
              if (fingerprint) query.set('fp', fingerprint);
              const flow = String(item.flow || '');
              if (flow) query.set('flow', flow);
              const ws = item['ws-opts'] || item.wsOpts || {};
              const headers = ws.headers || {};
              if (network === 'ws') {
                if (headers.Host || headers.host || item.requestHost) query.set('host', headers.Host || headers.host || item.requestHost);
                if (ws.path || item.path) query.set('path', ws.path || item.path);
              }
              const auth = type === 'vless'
                ? encodeURIComponent(String(item.uuid || item.id || username))
                : (type === 'trojan'
                  ? encodeURIComponent(password || username)
                  : ((username || password) ? encodeURIComponent(username) + ':' + encodeURIComponent(password) : ''));
              const queryString = query.toString();
              return type + '://' + auth + (auth ? '@' : '') + host + ':' + port + (queryString ? '?' + queryString : '') + '#' + fragment;
            }).filter(Boolean);
            if (!lines.length) throw new Error('无法识别代理协议或缺少有效服务器/端口。请确保 JSON 节点包含 type/protocol，或提供完整代理链接。');
            importText.value = lines.join('\n'); showMsg(`成功解析 ${lines.length} 条节点；导入时将按协议链接格式提交`, 'success');
          } catch (err) { showMsg('JSON 解析失败：' + err.message, 'error'); importText.value = ''; }
        } else {
          importText.value = content; showMsg('文件读取成功，请点击导入', 'success');
        }
      };
      reader.readAsText(file);
    };

    const importProxies = async () => {
      const content = String(importText.value || '').trim();
      if (!content) return showMsg('请输入或上传代理链接', 'warning');
      if (importing.value) return;
      importing.value = true;
      try {
        // Large imports use authenticated HTTP rather than the realtime WebSocket.
        // This keeps the browser event loop free while the server validates and syncs
        // a large batch, and avoids the short WebSocket RPC timeout.
        const response = await api('/api/v1/proxies/import', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ content, machine_code: importMachineCode.value || '' })
        });
        if (!response.ok) throw new Error(await parseErr(response));
        const data = await response.json();
        const success = Number(data.success) || 0;
        const fail = Number(data.fail) || 0;
        if (data.sync_failed) {
          showMsg(`代理导入已完成：成功 ${success} 条，失败 ${fail} 条。${data.message || ''}。请进入节点设备详情的“Mihomo 配置”页检查当前设备配置。`, 'warning');
        } else if (success === 0) {
          showMsg(data.message || '没有成功导入节点，请检查格式和服务端日志', 'warning');
        } else if (fail > 0) {
          showMsg(`导入完成：成功 ${success} 条，跳过重复 ${Number(data.skipped) || 0} 条，失败 ${fail} 条。${data.message || ''}`, 'warning');
        } else if (Number(data.skipped) > 0) {
          showMsg(`导入完成：新增 ${success} 条，跳过已存在的相同节点 ${Number(data.skipped)} 条`, 'success');
        } else {
          showMsg(`导入成功 ${success} 条`, 'success');
        }
        await loadProxies();
        if (success > 0) showImport.value = false;
      } catch (e) {
        showMsg((e && e.name === 'TypeError') ? '导入请求连接中断，结果暂时无法确认。请先刷新代理列表；再次导入时系统会跳过已存在的相同节点。' : (e.message || '导入失败'), 'error');
      } finally {
        importing.value = false;
      }
    };

    const agentRefreshing = ref(false);
    let agentBindingRevision = 0;
    let agentStatusRevision = 0;
    let serverClockOffsetMs = 0;
    const serverNowSeconds = () => (Date.now() + serverClockOffsetMs) / 1000;
    const syncServerClock = (serverTime) => {
      const value = Number(serverTime) || 0;
      if (value > 0) serverClockOffsetMs = value * 1000 - Date.now();
    };
    const loadAgentsData = async () => {
      // Never overlap instance requests. Once data exists, refresh silently so
      // the current list and expanded cards remain mounted while the request runs.
      if (agentLoading.value || agentRefreshing.value) return;
      const revocationRevision = agentBindingRevision;
      const statusRevision = agentStatusRevision;
      let retryAfterRevocation = false;
      let retryAfterStatusEvent = false;
      const hasExistingData = agentEntries.value.length > 0;
      if (hasExistingData) agentRefreshing.value = true;
      else agentLoading.value = true;
      if (!hasExistingData) agentLoadError.value = '';
      try {
        const result = await sendBrowserWSControl({ type: 'agents.list.get' });
        const data = result.data || {};
        const firstAgent = Object.values(data).find(item => item && Number(item.server_time) > 0);
        if (firstAgent) syncServerClock(firstAgent.server_time);
        const now = Math.floor(serverNowSeconds());
        const list = [];
        Object.keys(data || {}).forEach(code => {
          const item = data[code] || {};
          const last = Number(item.last_seen) || 0;
          const ageSeconds = now - last;
          const online = last > 0 && ageSeconds >= 0 && ageSeconds < 90;
          const status = item.status && typeof item.status === 'object' ? item.status : {};
          const pendingCommand = item.pending_command && typeof item.pending_command === 'object' ? item.pending_command : null;
          const pendingSmartDNSDesired = pendingCommand && pendingCommand.type === 'set_smartdns_enabled' && typeof pendingCommand.enabled === 'boolean'
            ? pendingCommand.enabled : null;
          const desiredSmartDNSState = pendingSmartDNSDesired !== null ? pendingSmartDNSDesired
            : (typeof item.smartdns_enabled === 'boolean' ? item.smartdns_enabled : null);
          const reportedAt = Number(status.received_at) || 0;
          const hostname = String(status.hostname || '');
          const os = String(status.os || '');
          const arch = String(status.arch || '');
          const mihomoVersion = normalizeMihomoVersion(status.mihomo_version);
          const runtimeReported = reportedAt > 0 || Boolean(hostname || os || arch || mihomoVersion);
          const lastError = String(status.last_error || '');

          let runtimeMessage = '';
          if (!runtimeReported) {
            runtimeMessage = last > 0
              ? '有认证通信记录，但没有有效运行状态；请检查 Agent 心跳上报日志、版本和主控地址'
              : '尚无通信记录；请检查 Agent 是否启动、绑定 Token 和主控地址';
          } else if (!online) {
            runtimeMessage = '运行状态已记录，但心跳已超时；请检查 Agent 进程和网络连接';
          } else if (!(status.mihomo_api_healthy === true || status.mihomo_healthy === true)) {
            runtimeMessage = lastError || 'Agent 已上报，但 Mihomo API 未通过健康检查';
          }

          list.push({
            code,
            note: String(item.note || ''),
            authorized: item.authorized === true,
            tokenConfigured: item.token_configured === true,
            connections: Number.isFinite(Number(status.connections)) ? Math.max(0, Number(status.connections)) : null,
            uploadSpeed: Math.max(0, Number(status.upload_speed) || 0),
            downloadSpeed: Math.max(0, Number(status.download_speed) || 0),
            telemetryStale: status.telemetry_stale === true,
            telemetrySampledAt: Number(status.telemetry_sampled_at_ms) > 0 ? Number(status.telemetry_sampled_at_ms) : 0,
            online,
            last_seen: last,
            hostname,
            os,
            arch,
            runtimePlatformReported: typeof status.runtime_platform === 'string' && status.runtime_platform.trim() !== '',
            runtimePlatform: String(status.runtime_platform || ''),
            tunSupportedReported: typeof status.tun_supported === 'boolean',
            tunSupported: typeof status.tun_supported === 'boolean' ? status.tun_supported : null,
            mihomoRunning: online && (status.mihomo_process_running === true || (status.mihomo_process_running === undefined && status.mihomo_healthy === true)),
            mihomoApiHealthy: online && (Object.prototype.hasOwnProperty.call(status, 'mihomo_api_healthy')
              ? status.mihomo_api_healthy === true : status.mihomo_healthy === true),
            mihomoRuntimeRulesVerified: typeof status.mihomo_runtime_rules_verified === 'boolean' ? status.mihomo_runtime_rules_verified : null,
            mihomoRuntimeRulesReadback: typeof status.mihomo_runtime_rules_readback === 'boolean' ? status.mihomo_runtime_rules_readback : null,
            mihomoRuntimeConfigReadback: typeof status.mihomo_runtime_config_readback === 'boolean' ? status.mihomo_runtime_config_readback : null,
            runtimeConfigSHA256: typeof status.runtime_config_sha256 === 'string' ? status.runtime_config_sha256 : '',
            runtimeConfigGeneration: Number.isSafeInteger(status.runtime_config_generation) && status.runtime_config_generation > 0 ? status.runtime_config_generation : 0,
            mihomoVersion,
            smartdnsImageIncludedReported: typeof status.smartdns_image_included === 'boolean',
            smartdnsImageIncluded: status.smartdns_image_included === true,
            smartdnsCapabilityReported: typeof status.smartdns_available === 'boolean',
            smartdnsControlSupportedReported: typeof status.smartdns_control_supported === 'boolean',
            smartdnsControlSupported: status.smartdns_control_supported === true,
            smartdnsRunningReported: online && typeof status.smartdns_running === 'boolean',
            smartdnsBinaryAvailable: status.smartdns_available === true,
            smartdnsAvailable: status.smartdns_available === true && status.smartdns_control_supported === true,
            // The Agent heartbeat is the source of actual state. The persisted
            // controller value is desired state only and must never masquerade
            // as an Agent report.
            smartdnsEnabledReported: online && typeof status.smartdns_enabled === 'boolean',
            smartdnsEnabled: online && status.smartdns_enabled === true,
            smartdnsDesiredEnabled: desiredSmartDNSState,
            smartdnsStatePending: online && desiredSmartDNSState !== null
              && typeof status.smartdns_enabled === 'boolean' && desiredSmartDNSState !== status.smartdns_enabled,
            smartdnsRunning: online && status.smartdns_running === true,
            smartdnsDNSHealthReported: typeof status.smartdns_dns_healthy === 'boolean',
            smartdnsDNSDegraded: online && status.smartdns_dns_degraded === true,
            smartdnsDomesticListener: online && status.smartdns_domestic_listener === true,
            smartdnsDomesticReported: online && typeof status.smartdns_domestic_listener === 'boolean',
            smartdnsDNSHealthy: online && status.smartdns_dns_healthy === true,
            smartdnsLastError: String(status.smartdns_last_error || ''),
            smartdnsVersion: String(status.smartdns_version || ''),
            smartdnsConfigHash: String(status.smartdns_config_sha256 || ''),
            runtimeReported,
            runtimeMessage,
            lastError,
            updated_at: formatAgentTimestamp(last),
            pendingCommand: item.pending_command && typeof item.pending_command === 'object' ? item.pending_command : null,
            commandResult: item.command_result && typeof item.command_result === 'object' ? item.command_result : null
          });
        });
        list.sort((a, b) => (b.last_seen || 0) - (a.last_seen || 0));
        if (revocationRevision !== agentBindingRevision) {
          // A revoke event arrived while this snapshot was loading. Discard it
          // and fetch a fresh authoritative snapshot after releasing the lock.
          retryAfterRevocation = true;
        } else if (statusRevision !== agentStatusRevision) {
          // A live heartbeat arrived while this snapshot was in flight. Its
          // newer status must not be overwritten by the older list response.
          retryAfterStatusEvent = true;
        } else {
          agentEntries.value = list;
          await loadMachineProxyModes(list);
        }
      } catch (e) {
        if (!hasExistingData) {
          agentLoadError.value = '读取实例失败：网络连接异常，请检查主控服务和浏览器连接。';
        } else {
          console.warn('静默刷新实例失败，保留现有列表', e);
        }
        console.error('读取实例失败', e);
        if (!hasExistingData) agentEntries.value = [];
      } finally {
        agentLoading.value = false;
        agentRefreshing.value = false;
        if (retryAfterRevocation || retryAfterStatusEvent) {
          Promise.resolve().then(() => loadAgentsData());
        }
      }
    };

    const loadMachineProxyModes = async (items) => {
      try {
        const res = await api('/api/v1/nodes/proxy-modes');
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || '读取机器代理模式失败');
        (Array.isArray(items) ? items : []).forEach(item => {
          if (item && item.code) machineProxyModes[item.code] = data[item.code] || 'rule';
        });
      } catch (e) { console.warn('批量读取机器代理模式失败', e); }
    };

    const openDeviceNoteEditor = (item) => { if (!item || !item.code) return; deviceNoteMachineCode.value = String(item.code); deviceNoteDraft.value = String(item.note || ''); deviceNoteDialog.value = true; };
    const saveDeviceNote = async () => {
      const code = String(deviceNoteMachineCode.value || '').trim(); const note = String(deviceNoteDraft.value || '').trim();
      if (!code || savingDeviceNote.value) return;
      if ([...note].length > 80) return showMsg('设备备注名不能超过 80 个字符', 'warning');
      savingDeviceNote.value = true;
      try {
        const res = await api('/api/v1/nodes/' + encodeURIComponent(code) + '/note', { method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify({note}) });
        const data = await res.json().catch(() => ({})); if (!res.ok) throw new Error(data.error || data.message || '保存设备备注名失败');
        const item = agentEntries.value.find(entry => entry.code === code); if (item) item.note = note;
        deviceNoteDialog.value = false; showMsg(data.message || '设备备注名已保存', 'success');
      } catch (e) { showMsg(e.message || '保存设备备注名失败', 'error'); } finally { savingDeviceNote.value = false; }
    };

    const saveMachineProxyMode = async (code) => {
      const machineCode = String(code || '').trim();
      if (!machineCode || savingMachineProxyMode[machineCode]) return;
      const mode = String(machineProxyModes[machineCode] || 'rule');
      savingMachineProxyMode[machineCode] = true;
      try {
        const res = await api('/api/v1/nodes/' + encodeURIComponent(machineCode) + '/proxy-mode', {
          method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ routing_mode: mode })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || data.message || '保存机器代理模式失败');
        showMsg(data.message || '机器代理模式已保存', 'success');
      } catch (e) { showMsg(e.message || '保存机器代理模式失败', 'error'); await loadMachineProxyModes([{ code: machineCode }]); }
      finally { savingMachineProxyMode[machineCode] = false; }
    };

    const setMachineSmartDNS = async (code, enabled) => {
      const machineCode = String(code || '').trim();
      if (!machineCode || savingMachineSmartDNS[machineCode]) return;
      savingMachineSmartDNS[machineCode] = true;
      try {
        const res = await api('/api/v1/nodes/' + encodeURIComponent(machineCode) + '/smartdns', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: enabled === true })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || data.message || 'SmartDNS 启停命令提交失败');
        showMsg(data.message || 'SmartDNS 命令已排队，等待 Agent 执行', 'success');
        await loadAgentsData();
      } catch (e) {
        showMsg(e.message || 'SmartDNS 启停失败', 'error');
        await loadAgentsData();
      } finally {
        savingMachineSmartDNS[machineCode] = false;
      }
    };

    const generateAgentToken = async () => {
      if (!newMachineCode.value) return showMsg('请输入机器码', 'warning');
      generating.value = true;
      try {
        const result = await sendBrowserWSControl({ type: 'agent.binding.generate', machine_code: newMachineCode.value });
        const data = result.data || result;
        if (data.token) {
          generatedToken.value = data.token; newMachineCode.value = ''; loadAgentsData();
        } else { showMsg(data.error || data.message || '生成失败', 'error'); }
      } catch (e) { showMsg(e.message || '网络错误', 'error'); }
      generating.value = false;
    };

    const loadAgentKernelUpdateInfo = async () => {
      const machineCode = String(kernelUpdateMachineCode.value || '').trim();
      if (!machineCode) return;
      kernelUpdateInfoLoading.value = true;
      kernelUpdateInfo.value = null;
      kernelUpdateVersion.value = '';
      kernelUpdateSHA256.value = '';
      try {
        const result = await sendBrowserWSControl({ type: 'agent.mihomo.update-info', machine_code: machineCode });
        const data = result.data || result;
        kernelUpdateInfo.value = data;
        kernelUpdateVersion.value = String(data.latest_version || '');
        kernelUpdateSHA256.value = String(data.sha256 || '').toLowerCase();
      } catch (e) {
        kernelUpdateInfo.value = { error: e.message || '查询官方版本失败' };
      } finally {
        kernelUpdateInfoLoading.value = false;
      }
    };

    const openAgentKernelUpdate = (code) => {
      kernelUpdateMachineCode.value = String(code || '').trim();
      kernelUpdateVersion.value = '';
      kernelUpdateSHA256.value = '';
      kernelUpdateInfo.value = null;
      kernelUpdateDialog.value = Boolean(kernelUpdateMachineCode.value);
      if (kernelUpdateDialog.value) loadAgentKernelUpdateInfo();
    };

    const queueAgentKernelUpdate = async () => {
      const machineCode = String(kernelUpdateMachineCode.value || '').trim();
      const version = String(kernelUpdateVersion.value || '').trim();
      const sha256 = String(kernelUpdateSHA256.value || '').trim().toLowerCase();
      if (!machineCode) return showMsg('请先选择目标 Agent', 'warning');
      if (kernelUpdateInfoLoading.value) return showMsg('正在查询官方版本和校验值，请稍候', 'warning');
      if (kernelUpdateInfo.value && kernelUpdateInfo.value.error) return showMsg('请先成功获取官方更新信息', 'warning');
      if (!/^v\d+\.\d+\.\d+$/.test(version)) return showMsg('官方版本信息无效，请重新查询', 'warning');
      if (!/^[a-f0-9]{64}$/.test(sha256)) return showMsg('官方 SHA-256 信息无效，请重新查询', 'warning');
      if (queueingKernelUpdate.value) return;
      try {
        await ElementPlus.ElMessageBox.confirm(
          '确认将 Agent ' + machineCode + '（' + (kernelUpdateInfo.value?.arch || '未知架构') + '）从 ' + (kernelUpdateInfo.value?.current_version || '未知版本') + ' 更新到官方稳定版 ' + version + '？Agent 在线时会下载、校验并测试新内核后应用。',
          '确认更新 Mihomo 内核',
          { type: 'warning', confirmButtonText: '一键更新', cancelButtonText: '取消' }
        );
      } catch (_) { return; }
      queueingKernelUpdate.value = true;
      try {
        const data = await sendBrowserWSControl({
          type: 'agent.mihomo.update',
          machine_code: machineCode,
          version,
          sha256
        });
        kernelUpdateDialog.value = false;
        showMsg(data.message || '更新任务已排队；Agent 在线时将执行', 'success');
      } catch (e) {
        showMsg(e.message || '排队更新失败', 'error');
      } finally {
        queueingKernelUpdate.value = false;
      }
    };

    const deleteAgent = async (code) => {
      if (!confirm('确定删除机器码 "' + code + '" 的 Token？')) return;
      try {
        await sendBrowserWSControl({ type: 'agent.binding.revoke', machine_code: code });
        if (selectedConfigNode.value === code) { selectedConfigNode.value = ''; configYaml.value = ''; }
        await loadAgentsData();
        showMsg('已撤销绑定；旧 Token 已失效', 'success');
      } catch (e) { showMsg(e.message || '删除失败', 'error'); }
    };

    const yamlIndent = line => {
      const match = String(line || '').match(/^ */);
      return match ? match[0].length : 0;
    };
    const yamlSectionBounds = (lines, section) => {
      const start = lines.findIndex(line => new RegExp('^' + section + ':\\s*(?:#.*)?$').test(line));
      if (start < 0) return null;
      const sectionIndent = yamlIndent(lines[start]);
      let end = start + 1;
      while (end < lines.length) {
        const line = lines[end];
        if (line.trim() && !/^\s*#/.test(line) && yamlIndent(line) <= sectionIndent) break;
        end++;
      }
      return { start, end, sectionIndent };
    };
    const assertUniqueYamlSections = (lines, sections) => {
      for (const section of sections) {
        const count = lines.filter(line => new RegExp('^' + section + ':\\s*(?:#.*)?$').test(line)).length;
        if (count > 1) throw new Error('YAML 存在重复的顶层 ' + section + ' 配置块；请先重新加载原始 YAML 并检查');
      }
    };
    const yamlChildIndent = (lines, bounds) => {
      let childIndent = Infinity;
      for (let i = bounds.start + 1; i < bounds.end; i++) {
        const line = lines[i];
        if (!line.trim() || /^\s*#/.test(line)) continue;
        const indent = yamlIndent(line);
        if (indent > bounds.sectionIndent) childIndent = Math.min(childIndent, indent);
      }
      return Number.isFinite(childIndent) ? childIndent : bounds.sectionIndent + 2;
    };
    const findYamlChild = (lines, bounds, key) => {
      const childIndent = yamlChildIndent(lines, bounds);
      const keyPattern = new RegExp('^' + key + ':(?:\\s|$)');
      const index = lines.findIndex((line, i) =>
        i > bounds.start && i < bounds.end &&
        yamlIndent(line) === childIndent &&
        keyPattern.test(line.trim())
      );
      return { index, indent: index >= 0 ? yamlIndent(lines[index]) : childIndent };
    };
    const setYamlScalar = (yaml, section, key, value) => {
      const lines = String(yaml || '').split(/\r?\n/);
      const bounds = yamlSectionBounds(lines, section);
      if (!bounds) {
        if (lines.length && lines[lines.length - 1].trim()) lines.push('');
        lines.push(section + ':', '  ' + key + ': ' + value);
      } else {
        const child = findYamlChild(lines, bounds, key);
        if (child.index >= 0) {
          const original = lines[child.index];
          const inlineComment = original.match(/\s+#.*$/);
          lines[child.index] = ' '.repeat(child.indent) + key + ': ' + value + (inlineComment ? inlineComment[0] : '');
        }
        else lines.splice(bounds.start + 1, 0, ' '.repeat(child.indent) + key + ': ' + value);
      }
      return lines.join('\n');
    };
    const readYamlScalar = (yaml, section, key) => {
      const lines = String(yaml || '').split(/\r?\n/), bounds = yamlSectionBounds(lines, section);
      if (!bounds) return '';
      const child = findYamlChild(lines, bounds, key);
      return child.index >= 0
        ? lines[child.index].trim().slice(key.length + 1).split('#')[0].trim().replace(/^['"]|['"]$/g, '')
        : '';
    };
    const readYamlList = (yaml, section, key) => {
      const lines = String(yaml || '').split(/\r?\n/), bounds = yamlSectionBounds(lines, section);
      if (!bounds) return '';
      const child = findYamlChild(lines, bounds, key);
      if (child.index < 0) return '';
      const raw = lines[child.index].trim().slice(key.length + 1).trim();
      if (raw === '[]' || raw === '') return '';
      if (raw.startsWith('[') && raw.endsWith(']')) {
        return raw.slice(1, -1).split(',').map(value => value.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean).join('\n');
      }
      const values = [];
      for (let i = child.index + 1; i < bounds.end; i++) {
        const line = lines[i];
        if (!line.trim() || /^\s*#/.test(line)) continue;
        if (yamlIndent(line) <= child.indent) break;
        const match = line.trim().match(/^-[ \t]*(.*)$/);
        if (match) values.push(match[1].replace(/^['"]|['"]$/g, '').trim());
      }
      if (values.length) return values.join('\n');
      return raw.replace(/^['"]|['"]$/g, '');
    };
    const setYamlList = (yaml, section, key, input) => {
      let lines = String(yaml || '').split(/\r?\n/);
      let bounds = yamlSectionBounds(lines, section);
      if (!bounds) {
        if (lines.length && lines[lines.length - 1].trim()) lines.push('');
        lines.push(section + ':');
        bounds = yamlSectionBounds(lines, section);
      }
      const values = String(input || '').split(/\r?\n/).map(value => value.trim()).filter(Boolean);
      const child = findYamlChild(lines, bounds, key);
      let index = child.index;
      if (index < 0) {
        lines.splice(bounds.end, 0, ' '.repeat(child.indent) + key + ':');
        index = bounds.end;
      }
      const keyIndent = yamlIndent(lines[index]);
      let end = index + 1;
      while (end < lines.length) {
        const line = lines[end];
        if (line.trim() && yamlIndent(line) <= keyIndent) break;
        end++;
      }
      if (!values.length) {
        lines.splice(index, end - index, ' '.repeat(keyIndent) + key + ': []');
      } else {
        lines.splice(index, end - index, ' '.repeat(keyIndent) + key + ':',
          ...values.map(value => ' '.repeat(keyIndent + 2) + '- ' + JSON.stringify(value)));
      }
      return lines.join('\n');
    };
    const syncConfigQuickSettingsFromYaml = () => {
      const isYamlEnabled = value => /^(?:true|yes|on)$/i.test(String(value || '').trim().replace(/^['"]|['"]$/g, ''));
      configTunEnabled.value = isYamlEnabled(readYamlScalar(configYaml.value, 'tun', 'enable'));
      configDnsEnabled.value = isYamlEnabled(readYamlScalar(configYaml.value, 'dns', 'enable'));
      configDnsNameservers.value = readYamlList(configYaml.value, 'dns', 'nameserver');
      configDnsFallback.value = readYamlList(configYaml.value, 'dns', 'fallback');
      configDnsDefaultNameservers.value = readYamlList(configYaml.value, 'dns', 'default-nameserver');
      configDnsProxyServerNameservers.value = readYamlList(configYaml.value, 'dns', 'proxy-server-nameserver');
    };
    const applyConfigQuickSettings = () => {
      if (!selectedConfigNode.value) return showMsg('请先选择节点', 'warning');
      try {
        let lines = String(configYaml.value || '').split(/\r?\n/);
        assertUniqueYamlSections(lines, ['tun', 'dns']);
        let yaml = setYamlScalar(lines.join('\n'), 'tun', 'enable', configTunEnabled.value ? 'true' : 'false');
        yaml = setYamlScalar(yaml, 'dns', 'enable', configDnsEnabled.value ? 'true' : 'false');
        for (const [key, value] of [
          ['nameserver', configDnsNameservers.value],
          ['fallback', configDnsFallback.value],
          ['default-nameserver', configDnsDefaultNameservers.value],
          ['proxy-server-nameserver', configDnsProxyServerNameservers.value]
        ]) {
          yaml = setYamlList(yaml, 'dns', key, value);
        }
        configYaml.value = yaml.replace(/\n*$/, '\n');
        syncConfigQuickSettingsFromYaml();
        showMsg('DNS 快捷设置已更新当前设备 YAML 草稿（尚未保存）；请检查后保存', 'success');
      } catch (error) {
        showMsg('快捷设置未写入：' + (error.message || String(error)), 'error');
      }
    };

    const loadNodeConfig = async () => {
      const code = String(selectedConfigNode.value || '').trim();
      const generation = ++nodeConfigLoadGeneration;
      configYaml.value = '';
      syncConfigQuickSettingsFromYaml();
      if (!code) return;
      try {
        const result = await sendBrowserWSControl({ type: 'node.config.get', machine_code: code });
        const data = result.data || result;
        if (generation !== nodeConfigLoadGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
        configYaml.value = String(data.config_yaml || '');
        nodeConfigNeedsReview.value = data.needs_review === true;
        nodeConfigReviewReason.value = String(data.review_reason || '');
        syncConfigQuickSettingsFromYaml();
        if (data.needs_review === true) {
          showMsg('该节点策略待复核：' + String(data.review_reason || '代理授权或路由输入已变化') + '。复核并保存完整 YAML 后才允许 Apply。', 'warning');
        } else {
          showMsg('已加载节点 ' + code + ' 的独立 YAML', 'success');
        }
      } catch (e) {
        if (generation !== nodeConfigLoadGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
        configYaml.value = '';
        nodeConfigNeedsReview.value = false;
        nodeConfigReviewReason.value = '';
        syncConfigQuickSettingsFromYaml();
        showMsg(e.message || '该节点尚无独立 YAML，请编辑后保存', 'warning');
      }
    };

    const openNodeConfigReview = () => {
      const details = document.getElementById('node-config-yaml-details');
      if (details) details.open = true;
      const editor = document.querySelector('.node-yaml-editor');
      const target = editor || document.getElementById('node-config-save-actions');
      if (target && typeof target.scrollIntoView === 'function') target.scrollIntoView({ behavior: 'smooth', block: 'center' });
    };

    const saveNodeConfig = async () => {
      const code = String(selectedConfigNode.value || '').trim(), yaml = String(configYaml.value || '');
      if (!code) return showMsg('保存失败：请先选择节点机器码', 'warning');
      if (!yaml.trim()) return showMsg('保存失败：YAML 配置不能为空', 'warning');
      if (savingConfig.value) return;
      savingConfig.value = true;
      try {
        const result = await sendBrowserWSControl({ type: 'node.config.save', machine_code: code, config_yaml: yaml });
        const data = result.data || result;
        if (result.ok === false || data.ok === false || data.error) throw new Error(result.error || data.error || data.message || '服务器拒绝保存配置');
        const verifyResult = await sendBrowserWSControl({ type: 'node.config.get', machine_code: code });
        const verify = verifyResult.data || verifyResult;
        if (String(verify.config_yaml || '') !== yaml) {
          showMsg('保存已返回，但 WebSocket 回读内容不一致；请重新加载核对', 'error');
          return;
        }
        if (String(selectedConfigNode.value || '').trim() !== code) return;
        if (verify.needs_review === true) {
          nodeConfigNeedsReview.value = true;
          nodeConfigReviewReason.value = String(verify.review_reason || '服务器仍标记该节点策略待复核');
          showMsg('YAML 已回读，但复核标记仍未清除；暂不允许 Apply', 'error');
          return;
        }
        nodeConfigNeedsReview.value = false;
        nodeConfigReviewReason.value = '';
        if (String(configYaml.value || '') !== yaml) {
          showMsg('已保存并验证提交时的 YAML；编辑器内容在保存期间发生变化，请再次保存最新修改', 'warning');
          return;
        }
        showMsg(data.message || '节点 YAML 保存并回读验证成功', 'success');
      } catch (e) {
        if (String(selectedConfigNode.value || '').trim() === code) showMsg('保存失败：' + (e.message || String(e)), 'error');
        console.error('[S5M node config] WebSocket save failed', { code, error: e });
      } finally { savingConfig.value = false; }
    };

    const applyNodeConfig = async () => {
      const code = String(selectedConfigNode.value || '').trim();
      const yaml = String(configYaml.value || '');
      if (!code) return showMsg('Apply 失败：请先选择节点机器码', 'warning');
      if (!yaml.trim()) return showMsg('Apply 失败：YAML 配置不能为空', 'warning');
      if (savingConfig.value || applyingConfig.value) return;
      if (!confirm('确认将当前节点 Mihomo 配置保存并授权 Agent Apply？只有这次明确确认才允许创建新的配置 generation。')) return;
      applyingConfig.value = true;
      try {
        const result = await sendBrowserWSControl({ type: 'node.config.apply', machine_code: code, config_yaml: yaml });
        const data = result.data || result;
        if (result.ok === false || data.ok === false || data.error) throw new Error(result.error || data.error || data.message || '服务器拒绝应用配置');
        if (String(selectedConfigNode.value || '').trim() !== code) return;
        if (String(configYaml.value || '') !== yaml) {
          showMsg('已授权提交时的配置；编辑器内容已变化，请再次执行“校验并应用配置”', 'warning');
          return;
        }
        showMsg(data.message || '配置应用授权成功；等待 Agent 回传应用结果', 'info');
      } catch (e) {
        if (String(selectedConfigNode.value || '').trim() === code) showMsg('Apply 失败：' + (e.message || String(e)), 'error');
      } finally {
        applyingConfig.value = false;
      }
    };

    const loadSmartDNSSavedSnapshot = async (code, generation) => {
      const [agents, saved] = await Promise.all([
        sendBrowserWSControl({ type: 'agents.list.get' }),
        sendBrowserWSControl({ type: 'smartdns.config.get', machine_code: code })
      ]);
      if (generation !== smartdnsLoadGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
      const item = (agents.data || {})[code] || {};
      const status = item.status || {};
      smartdnsStatus.value = {
        available: status.smartdns_available === true,
        running: status.smartdns_running === true,
        dnsHealthy: status.smartdns_dns_healthy === true,
        version: String(status.smartdns_version || ''),
        configHash: String(status.smartdns_config_sha256 || ''),
        lastError: String(status.smartdns_last_error || '')
      };
      const config = String((saved.data || {}).config || '');
      smartdnsYaml.value = config;
      smartdnsUpstreamInput.value = config.split(/\r?\n/)
        .map(line => line.trim())
        .filter(line => /^server-https\s/.test(line) && !/\s-group\s/.test(line))
        .join('\n');
      smartdnsDomesticUpstreamInput.value = config.split(/\r?\n/)
        .map(line => line.trim())
        .filter(line => /^server-https\s/.test(line) && /\s-group\s+china-dot(?:\s|$)/.test(line))
        .join('\n');
      smartdnsResult.value = config
        ? '已显示该节点最近一次从 Agent 确认保存的 SmartDNS 配置'
        : '当前节点尚无已回传的 SmartDNS 配置；正在请求 Agent 读取磁盘配置';
    };

    const loadSmartDNSSavedConfigAfterCommand = async (code) => {
      const generation = smartdnsLoadGeneration;
      try {
        await loadSmartDNSSavedSnapshot(code, generation);
      } catch (e) {
        if (String(selectedConfigNode.value || '').trim() === code) {
          smartdnsResult.value = 'Agent 已返回命令结果，但刷新配置副本失败：' + (e.message || String(e));
        }
      }
    };

    const loadSmartDNSConfig = async () => {
      const code = String(selectedConfigNode.value || '').trim();
      if (!code || loadingSmartDNS.value) return;
      const node = selectedSmartDNSNode.value;
      if (node && node.online && node.runtimeReported && node.smartdnsImageIncludedReported && !node.smartdnsImageIncluded) {
        smartdnsYaml.value = '';
        smartdnsResult.value = '当前 Agent 使用无 SmartDNS 镜像，不支持读取或应用 SmartDNS 配置。';
        return;
      }
      loadingSmartDNS.value = true;
      const generation = ++smartdnsLoadGeneration;
      try {
        await loadSmartDNSSavedSnapshot(code, generation);
        if (generation !== smartdnsLoadGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
        try {
          const requested = await sendBrowserWSControl({ type: 'smartdns.config.read', machine_code: code });
          if (generation !== smartdnsLoadGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
          smartdnsResult.value += '；已请求 Agent 读取当前磁盘配置，收到回执后会自动更新此处内容';
          if (requested.message) smartdnsResult.value += '（' + requested.message + '）';
        } catch (readError) {
          if (generation !== smartdnsLoadGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
          smartdnsResult.value += '；Agent 实时读取请求未排队：' + (readError.message || String(readError));
        }
      } catch (e) {
        if (generation !== smartdnsLoadGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
        smartdnsResult.value = '读取失败：' + (e.message || String(e));
        showMsg(smartdnsResult.value, 'error');
      } finally { if (generation === smartdnsLoadGeneration) loadingSmartDNS.value = false; }
    };

    const applySmartDNSConfig = async () => {
      const code = String(selectedConfigNode.value || '').trim();
      const config = String(smartdnsYaml.value || '');
      if (!code) return showMsg('请先选择 Agent 节点', 'warning');
      if (!config.trim()) return showMsg('SmartDNS 配置不能为空', 'warning');
      if (applyingSmartDNS.value) return;
      if (!confirm('确认将 SmartDNS 配置发送到节点 ' + code + ' 并应用？此操作只影响 SmartDNS。')) return;
      applyingSmartDNS.value = true;
      const generation = ++smartdnsApplyGeneration;
      try {
        const result = await sendBrowserWSControl({ type: 'smartdns.config.apply', machine_code: code, config });
        if (generation !== smartdnsApplyGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
        if (result.ok === false) throw new Error(result.error || '主控拒绝 SmartDNS 配置命令');
        smartdnsResult.value = result.message || '已排队，尚未确认 Agent 应用结果';
        showMsg(smartdnsResult.value, 'info');
      } catch (e) {
        if (generation !== smartdnsApplyGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
        smartdnsResult.value = '提交失败：' + (e.message || String(e));
        showMsg(smartdnsResult.value, 'error');
      } finally { if (generation === smartdnsApplyGeneration) applyingSmartDNS.value = false; }
    };

    const applySmartDNSUpstreamDraft = () => {
      const code = String(selectedConfigNode.value || '').trim();
      if (!code) return showMsg('请先选择 Agent 节点', 'warning');
      if (!selectedSmartDNSNode.value || !selectedSmartDNSNode.value.smartdnsAvailable) {
        return showMsg('当前 Agent 不支持 SmartDNS 远程管理', 'warning');
      }
      if (!String(smartdnsYaml.value || '').trim()) {
        return showMsg('请先读取当前 SmartDNS 配置，再更新上游 DNS', 'warning');
      }
      const entries = String(smartdnsUpstreamInput.value || '').split(/\r?\n/)
        .map(line => line.trim()).filter(Boolean);
      if (!entries.length) return showMsg('至少填写一条 DoH/HTTPS/443 上游', 'warning');
      for (const [index, line] of entries.entries()) {
        const fields = line.split(/\s+/);
        if (fields[0] !== 'server-https' || fields.length < 3
            || /[\x00-\x1f\x7f$\x60]/.test(line)
            || fields.includes('-group') || fields.includes('-proxy')
            || fields.includes('-exclude-default-group')
            || fields.includes('-no-check-certificate') || fields.includes('-k')) {
          return showMsg('第 ' + (index + 1) + ' 条上游格式无效：仅允许默认组 server-https hostname DoH/443 上游指令，不能设置明文、代理或跳过证书校验', 'error');
        }
        const hostNameIndex = fields.indexOf('-host-name');
        const verifyIndex = fields.indexOf('-tls-host-verify');
        if (hostNameIndex < 0 || verifyIndex < 0 || !fields[hostNameIndex + 1] || !fields[verifyIndex + 1]) {
          return showMsg('第 ' + (index + 1) + ' 条上游必须同时设置 -host-name 与 -tls-host-verify', 'error');
        }
      }
      const currentLines = String(smartdnsYaml.value || '').split(/\r?\n/);
      const retained = currentLines.filter(line => {
        const trimmed = line.trim();
        return !(/^(server-tls|server-https|server-quic)\s/.test(trimmed) && !/\s-group\s/.test(trimmed));
      });
      const next = retained.filter(line => line.trim() !== '# 主控端默认加密上游');
      next.push('', '# 主控端默认加密上游', ...entries);
      const candidate = next.join('\n').replace(/\n{3,}/g, '\n\n').trim() + '\n';
      if (new TextEncoder().encode(candidate).length > 8 * 1024) {
        return showMsg('更新后的 SmartDNS 配置超过 Agent 允许的 8 KiB 限制', 'error');
      }
      smartdnsYaml.value = candidate;
      smartdnsResult.value = '上游 DNS 已更新到配置草稿；尚未应用到 Agent，请点击“校验并应用配置”。';
      showMsg('已更新 SmartDNS YAML 草稿', 'success');
    };

    const applySmartDNSDomesticUpstreamDraft = () => {
      const code = String(selectedConfigNode.value || '').trim();
      const node = selectedSmartDNSNode.value;
      if (!code) return showMsg('请先选择 Agent 节点', 'warning');
      if (!node || !node.online || !node.runtimeReported || !node.smartdnsImageIncludedReported
          || !node.smartdnsImageIncluded || !node.smartdnsAvailable) {
        return showMsg('需要在线 Agent 确认 SmartDNS 镜像、程序和远程管理能力后才能编辑国内上游', 'warning');
      }
      if (!String(smartdnsYaml.value || '').trim()) {
        return showMsg('请先读取当前 SmartDNS 配置，再更新国内上游', 'warning');
      }
      const entries = String(smartdnsDomesticUpstreamInput.value || '').split(/\r?\n/)
        .map(line => line.trim()).filter(Boolean);
      if (!entries.length) return showMsg('至少填写一条国内 DoH/HTTPS/443 上游；留空不会清除现有国内组', 'warning');
      const allowlist = {
        'https://dns.alidns.com/dns-query|223.5.5.5': 'dns.alidns.com',
        'https://dns.alidns.com/dns-query|223.6.6.6': 'dns.alidns.com',
        'https://dns.alidns.com/dns-query|2400:3200::1': 'dns.alidns.com',
        'https://dns.alidns.com/dns-query|2400:3200:baba::1': 'dns.alidns.com',
        'https://doh.pub/dns-query|1.12.12.12': 'doh.pub',
        'https://doh.pub/dns-query|120.53.53.53': 'doh.pub'
      };
      for (const [index, line] of entries.entries()) {
        const fields = line.split(/\s+/);
        if (fields[0] !== 'server-https' || fields.length < 3
            || /[\x00-\x1f\x7f$\x60]/.test(line)) {
          return showMsg('第 ' + (index + 1) + ' 条国内上游格式无效，只允许固定白名单 HTTPS/443 指令', 'error');
        }
        const values = {};
        let excludeDefaultGroup = 0;
        for (let i = 2; i < fields.length; i++) {
          const flag = fields[i];
          if (flag === '-exclude-default-group') { excludeDefaultGroup++; continue; }
          if (!['-host-ip', '-host-name', '-tls-host-verify', '-group'].includes(flag)
              || !fields[i + 1] || fields[i + 1].startsWith('-') || values[flag]) {
            return showMsg('第 ' + (index + 1) + ' 条国内上游包含不支持、重复或缺少参数的选项', 'error');
          }
          values[flag] = fields[++i];
        }
        const expectedHost = allowlist[fields[1] + '|' + (values['-host-ip'] || '')];
        if (!expectedHost || values['-host-name'] !== expectedHost
            || values['-tls-host-verify'] !== expectedHost
            || values['-group'] !== 'china-dot' || excludeDefaultGroup !== 1) {
          return showMsg('第 ' + (index + 1) + ' 条国内上游必须匹配 Agent 固定白名单：阿里云/腾讯 DoH 域名、固定 IP、TLS 主机名及 china-dot 组', 'error');
        }
      }
      const currentLines = String(smartdnsYaml.value || '').split(/\r?\n/);
      const retained = currentLines.filter(line => {
        const trimmed = line.trim();
        return !(/^server-(tls|https|quic)\s/.test(trimmed) && /\s-group\s+china-dot(?:\s|$)/.test(trimmed));
      });
      const next = retained.filter(line => line.trim() !== '# 主控端国内加密上游');
      next.push('', '# 主控端国内加密上游', ...entries);
      const candidate = next.join('\n').replace(/\n{3,}/g, '\n\n').trim() + '\n';
      if (new TextEncoder().encode(candidate).length > 8 * 1024) {
        return showMsg('更新后的 SmartDNS 配置超过 Agent 允许的 8 KiB 限制', 'error');
      }
      smartdnsYaml.value = candidate;
      smartdnsResult.value = '国内 china-dot 上游已更新到配置草稿；尚未应用到 Agent，请点击“校验并应用配置”。';
      showMsg('已更新国内 SmartDNS YAML 草稿', 'success');
    };

    const safeCopy = async (text) => {
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(String(text ?? ''));
        } else {
          const t = document.createElement('textarea');
          t.value = String(text ?? '');
          t.style.position = 'fixed';
          t.style.left = '-9999px';
          document.body.appendChild(t);
          t.select();
          const ok = document.execCommand('copy');
          document.body.removeChild(t);
          if (!ok) throw new Error('浏览器复制操作失败');
        }
        showMsg('复制成功', 'success');
      } catch (e) {
        showMsg('复制失败：' + (e.message || '请检查浏览器权限'), 'error');
      }
    };


    const loadSettings = async () => {
      // Reconnects preserve an issued URL; they must never rotate its credential.
      const code = String(selectedConfigNode.value || '').trim();
      if (subscriptionLoadedMachineCode !== code) {
        subUrl.value = '';
        subscriptionLoadedMachineCode = code;
      }
      subUrlError.value = code && !subUrl.value ? '当前设备尚未生成订阅链接；请点击“生成/轮换订阅链接”。' : '';
    };

    const generateSubscriptionLink = async () => {
      const code = String(selectedConfigNode.value || '').trim();
      if (!code) return showMsg('请先选择设备', 'warning');
      const generation = ++subscriptionLoadGeneration;
      subUrlError.value = '';
      try {
        const res = await api('/api/v1/nodes/' + encodeURIComponent(code) + '/subscription-token', { method: 'POST' });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || data.message || '生成设备订阅链接失败');
        if (generation !== subscriptionLoadGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
        const configured = String(data.subscribe_url || '').trim();
        if (!configured) throw new Error('主控端未返回设备订阅链接');
        subUrl.value = new URL(configured, window.location.href).toString();
        subscriptionLoadedMachineCode = code;
        showMsg('设备订阅链接已生成；旧链接已失效，请立即复制保存', 'success');
      } catch (e) {
        if (generation === subscriptionLoadGeneration) {
          subUrl.value = '';
          subUrlError.value = e && e.message ? e.message : '请检查主控端连接后重试';
          showMsg(subUrlError.value, 'error');
        }
      }
    };

    const revokeSubscriptionLink = async () => {
      const code = String(selectedConfigNode.value || '').trim();
      if (!code) return showMsg('请先选择设备', 'warning');
      try {
        await ElementPlus.ElMessageBox.confirm('撤销后当前设备的订阅链接将立即失效，确定继续？', '撤销订阅凭据', { type: 'warning' });
        const res = await api('/api/v1/nodes/' + encodeURIComponent(code) + '/subscription-token', { method: 'DELETE' });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || data.message || '撤销设备订阅凭据失败');
        if (String(selectedConfigNode.value || '').trim() !== code) return;
        subUrl.value = '';
        subUrlError.value = '当前设备订阅凭据已撤销。';
        showMsg(data.message || '设备订阅凭据已撤销', 'success');
      } catch (e) {
        if (e === 'cancel' || e === 'close') return;
        showMsg(e && e.message ? e.message : '撤销设备订阅凭据失败', 'error');
      }
    };

    const loadSmartDNSRoutingStrategy = async () => {
      const code = String(selectedConfigNode.value || '').trim();
      const generation = ++smartdnsRoutingLoadGeneration;
      if (!code) {
        smartdnsPerClientLocked.value = true;
        smartdnsRoutingMode.value = 'shared';
        smartdnsPerClientRoutesInput.value = '[]';
        smartdnsRoutingStrategy.value = 'fallback';
        smartdnsIPv4ProxyName.value = '';
        smartdnsIPv6ProxyName.value = '';
        return;
      }
      try {
        const res = await api('/api/v1/nodes/' + encodeURIComponent(code) + '/smartdns-routing');
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || '读取节点 SmartDNS 出口策略失败');
        if (generation !== smartdnsRoutingLoadGeneration || String(selectedConfigNode.value || '').trim() !== code) return;
        if (!String(data.config || '').trim()) {
          smartdnsPerClientLocked.value = false;
          smartdnsRoutingMode.value = 'shared';
          smartdnsPerClientRoutesInput.value = '[]';
          smartdnsRoutingStrategy.value = 'fallback';
          smartdnsIPv4ProxyName.value = '';
          smartdnsIPv6ProxyName.value = '';
        } else {
          const routing = JSON.parse(data.config);
          smartdnsRoutingMode.value = routing.mode === 'per_client' ? 'per_client' : 'shared';
          smartdnsPerClientLocked.value = routing.mode === 'per_client';
          smartdnsPerClientRoutesInput.value = JSON.stringify(Array.isArray(routing.clients) ? routing.clients : [], null, 2);
          smartdnsRoutingStrategy.value = ['url-test', 'select', 'fallback'].includes(routing.strategy) ? routing.strategy : 'fallback';
          smartdnsIPv4ProxyName.value = String(routing.ipv4_proxy_name || '');
          smartdnsIPv6ProxyName.value = String(routing.ipv6_proxy_name || '');
        }
      } catch (e) {
        if (generation === smartdnsRoutingLoadGeneration) {
          // Unknown stored policy state must not permit an overwrite.
          smartdnsPerClientLocked.value = true;
          smartdnsRoutingMode.value = 'shared';
          smartdnsPerClientRoutesInput.value = '[]';
          smartdnsRoutingStrategy.value = 'fallback';
          smartdnsIPv4ProxyName.value = '';
          smartdnsIPv6ProxyName.value = '';
          showMsg(e.message || '读取节点 SmartDNS 出口策略失败', 'error');
        }
      }
    };

    const saveSmartDNSRoutingStrategy = async () => {
      const code = String(selectedConfigNode.value || '').trim();
      if (!code) return showMsg('请先选择节点', 'warning');
      if (savingSmartDNSRouting.value) return;
      const mode = smartdnsRoutingMode.value === 'per_client' ? 'per_client' : 'shared';
      const strategy = String(smartdnsRoutingStrategy.value || 'fallback');
      if (!['url-test', 'select', 'fallback'].includes(strategy)) {
        showMsg('SmartDNS 出口策略无效', 'error');
        return;
      }
      let routing;
      if (mode === 'per_client') {
        let clients;
        try { clients = JSON.parse(String(smartdnsPerClientRoutesInput.value || '[]')); }
        catch (_) { return showMsg('客户端映射必须是有效 JSON 数组', 'warning'); }
        if (!Array.isArray(clients) || clients.length === 0) return showMsg('按客户端模式至少需要一条客户端映射', 'warning');
        routing = JSON.stringify({ mode, strategy, clients });
      } else {
        const ipv4ProxyName = String(smartdnsIPv4ProxyName.value || '').trim();
        const ipv6ProxyName = String(smartdnsIPv6ProxyName.value || '').trim();
        if (!ipv4ProxyName) return showMsg('必须指定 IPv4 DoH 专用代理节点', 'warning');
        if (!ipv6ProxyName) return showMsg('必须指定 IPv6 DoH 专用代理节点', 'warning');
        routing = JSON.stringify({ mode, strategy, ipv4_proxy_name: ipv4ProxyName, ipv6_proxy_name: ipv6ProxyName });
      }
      savingSmartDNSRouting.value = true;
      try {
        const res = await api('/api/v1/nodes/' + encodeURIComponent(code) + '/smartdns-routing', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ config: routing })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || data.message || '保存节点 SmartDNS 出口策略失败');
        showMsg(data.message || '当前节点 SmartDNS 出口策略已保存', 'success');
        await loadSmartDNSRoutingStrategy();
      } catch (e) {
        showMsg(e.message || '保存节点 SmartDNS 出口策略失败', 'error');
        await loadSmartDNSRoutingStrategy();
      } finally {
        savingSmartDNSRouting.value = false;
      }
    };

    onMounted(async () => {
      if (!token.value) return;
      try {
        // Restore the authoritative account state before opening protected pages
        // or requesting a browser-event ticket. In particular, the forced
        // password-change gate must survive a full page refresh.
        const response = await fetch('/api/v1/auth/me', { headers: authHeaders() });
        if (response.status === 401) {
          logout();
          return;
        }
        if (!response.ok) {
          throw new Error('验证登录状态失败：HTTP ' + response.status);
        }
        const user = await response.json();
        if (!user || typeof user.username !== 'string' || !user.username.trim()) {
          logout();
          return;
        }
        currentUser.value = user.username;
        page.value = 'dashboard';
        if (user.must_change_password === true) {
          pwdForceRequired.value = true;
          resetPwdForm();
          pwdDialog.value = true;
          browserEventsStopped = true;
          return;
        }
        pwdForceRequired.value = false;
        pwdDialog.value = false;
        // Preserve the normal authenticated startup sequence after the
        // authoritative session check succeeds.
        switchPage('dashboard');
        loadAgentsData();
        browserEventsStopped = false;
        connectBrowserEvents();
        startStaleStatusTimer();
      } catch (error) {
        // Do not discard a possibly valid token on transient server/network
        // failures, but do not start authenticated data channels until /me
        // has successfully established the current account state.
        console.error('恢复登录状态失败', error);
        showMsg(error.message || '无法验证登录状态，请检查主控服务连接', 'error');
      }
    });

    onUnmounted(() => {
      if (overviewTimer !== null) clearInterval(overviewTimer);
      overviewTimer = null;
      if (staleStatusTimer !== null) clearInterval(staleStatusTimer);
      staleStatusTimer = null;
      stopBrowserEvents();
    });

    return {
      page, deviceDetailTab, token, loginUser, loginPass, loggingIn, currentUser,
      pwdDialog, pwdForceRequired, pwdSaving, pwdForm, handleLoginEnter, handleUserMenu, resetPwdForm, changeAdminPassword,
      overview, traffic, isTelemetryFresh, formatTelemetrySampledAt, realtimeStatus, connectBrowserEvents, proxies, loadingProxies, filteredProxies, selectedMachineProxies, availableMachineCodes, proxyGroupCodes, activeGroup,
      getUnboundCount, getMachineProxyCount, machineCodeOptionLabel, proxyGroupLabel, machineCodeStatus, nodeConfigState, openProxiesForMachine, openNodeConfigForMachine,
      newMachineCode, generatedToken, generating, agentEntries, agentLoading, agentRefreshing, agentSearch, agentStatusFilter, filteredAgentEntries, deviceNoteDialog, deviceNoteMachineCode, deviceNoteDraft, savingDeviceNote, openDeviceNoteEditor, saveDeviceNote,
      configYaml, configTunEnabled, configDnsEnabled, configDnsNameservers, configDnsFallback, configDnsDefaultNameservers, configDnsProxyServerNameservers, syncConfigQuickSettingsFromYaml, applyConfigQuickSettings, applyNodeConfig, applyingConfig,
      selectedConfigNode, savingConfig, publishing, subUrl, subUrlError, generateSubscriptionLink, revokeSubscriptionLink,
      smartdnsYaml, smartdnsUpstreamInput, applySmartDNSUpstreamDraft, smartdnsDomesticUpstreamInput, applySmartDNSDomesticUpstreamDraft, loadingSmartDNS, applyingSmartDNS, smartdnsResult, smartdnsStatus, loadSmartDNSConfig, applySmartDNSConfig,
      smartdnsRoutingMode, smartdnsRoutingStrategy, smartdnsIPv4ProxyName, smartdnsIPv6ProxyName, smartdnsPerClientRoutesInput, smartdnsProxyOptions, smartdnsPerClientLocked, savingSmartDNSRouting, loadSmartDNSRoutingStrategy, saveSmartDNSRoutingStrategy, selectedSmartDNSNode, smartdnsRuntimeView,
      kernelUpdateDialog, kernelUpdateMachineCode, kernelUpdateVersion, kernelUpdateSHA256, queueingKernelUpdate, kernelUpdateInfo, kernelUpdateInfoLoading,
      openAgentKernelUpdate, loadAgentKernelUpdateInfo, queueAgentKernelUpdate,
      systemLogs, loadingSystemLogs, restoringBackup, loadSystemLogs, downloadBackup, restoreBackup,
      proxyDialog, proxyForm, savingProxy, proxySearch,
      machineProxyModes, savingMachineProxyMode, saveMachineProxyMode,
      savingMachineSmartDNS, setMachineSmartDNS,
      showImport, importTab, importText, importing, importMachineCode, selectedProxyIds, proxyTableRef, allFilteredProxiesSelected, toggleSelectAllFilteredProxies, bulkMachineCode, bulkProxyBusy, onProxySelectionChange, toggleMobileProxySelection, bulkDeleteProxies, bulkBindProxies,
      switchPage, doLogin, logout, loadOverview,
      loadProxies, openCreateProxy, openEditProxy, saveProxy, deleteProxy, importProxies, handleFileUpload,
      loadAgentsData, generateAgentToken, deleteAgent, safeCopy,
      loadNodeConfig, loadSettings, saveNodeConfig, nodeConfigNeedsReview, nodeConfigReviewReason, openNodeConfigReview,
      fmtBytes, fmtSpeed
    };
  }
}).use(ElementPlus).mount('#app');
