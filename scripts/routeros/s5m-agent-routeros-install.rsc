# S5M Agent RouterOS 一键部署脚本
# Target: MikroTik RouterOS 7.x, x86_64 / arm64
# Tested by project CI on Linux AMD64/ARM64 containers; real RouterOS hardware validation is still required.
#
# 使用前请编辑下方「现场参数」：
# 1) 确认外接磁盘名（默认 disk1）
# 2) 修改 RouterOS LAN 地址、管理网段和 interface-list（默认 MikroTik 常见 LAN）
# 3) 在电脑上执行 sha256sum -c，确认对应 tar.sha256 为 OK 后，把 IMAGE_SHA256_VERIFIED 改为 yes
# 4) 上传解压并重命名后的 s5m-agent-no-smartdns-linux-<arch>.docker.tar 到 disk1/s5m-agent/
#
# 在 RouterOS 终端执行：
# /import file-name=disk1/s5m-agent/routeros-install.rsc
#
# 此脚本不下载、不发布镜像；不启用 TUN；不删除已有配置或容器。

:put "============================================================";
:put " S5M Agent RouterOS installer";
:put "============================================================";

# ------------------------- 现场参数 -------------------------
:local diskName "disk1";
:local routerLanIP "192.168.88.1";
:local managementCIDR "192.168.88.0/24";
:local lanInterfaceList "LAN";
:local wanInterfaceList "WAN";

:local containerName "s5m-agent";
:local vethName "veth-s5m-agent";
:local containerIP "172.31.255.2";
:local routerContainerIP "172.31.255.1";
:local containerPrefix "30";
:local containerCIDR "172.31.255.0/30";
:local managementPort "18080";

# 只有在电脑上完成 sha256sum -c 并确认 OK 后才改为 yes。
:local imageSHA256Verified "no";

# ------------------------- 基础预检 -------------------------
:local rosVersion [/system/resource get version];
:local architecture [/system/resource get architecture-name];
:local deviceModeContainer [/system/device-mode get container];

:put ("RouterOS version: " . $rosVersion);
:put ("Architecture: " . $architecture);
:put ("Container device-mode: " . $deviceModeContainer);

:if ([:pick $rosVersion 0 2] != "7.") do={
    :error "仅支持 RouterOS 7.x；已停止，未修改配置";
};

:if (($architecture != "arm64") && ($architecture != "x86_64")) do={
    :error ("不支持此架构: " . $architecture . "；仅支持 arm64 / x86_64（映射为 ARM64 / AMD64 通用 Linux 镜像）");
};

:if ($deviceModeContainer != "yes") do={
    :error "Container device-mode 未启用。请先备份配置并按 MikroTik 要求完成实体确认，再重新运行";
};

:if ([:len [/system/package find where name="container" and disabled=no]] = 0) do={
    :error "未检测到已启用的 container package；请安装/启用后重试";
};

:if ([:len [/interface/list find where name=$lanInterfaceList]] = 0) do={
    :error ("找不到 LAN interface-list: " . $lanInterfaceList . "；请修改脚本现场参数");
};

:if ([:len [/interface/list find where name=$wanInterfaceList]] = 0) do={
    :error ("找不到 WAN interface-list: " . $wanInterfaceList . "；请修改脚本现场参数");
};

# 管理 IP 必须确实配置在 RouterOS 上，避免生成不可达的管理 DNAT。
:local routerLanIPFound false;
:foreach addressId in=[/ip/address find] do={
    :local configuredAddress [/ip/address get $addressId address];
    :if ([:pick $configuredAddress 0 [:len $routerLanIP]] = $routerLanIP) do={
        :set routerLanIPFound true;
    };
};
:if ($routerLanIPFound = false) do={
    :error ("routerLanIP 不属于本机已配置地址: " . $routerLanIP . "；请修改现场参数");
};

:if ($imageSHA256Verified != "yes") do={
    :error "尚未确认镜像 SHA-256。请在电脑执行 sha256sum -c 并把 imageSHA256Verified 改为 yes";
};

# ------------------------- 架构与文件检查 -------------------------
:local baseDir ($diskName . "/s5m-agent");
:local rootDir ($baseDir . "/root");
:local dataDir ($baseDir . "/data");
:local tmpDir ($diskName . "/tmp");
:local imageArch $architecture;
:if ($architecture = "x86_64") do={ :set imageArch "amd64"; };
:local imageName ("s5m-agent-no-smartdns-linux-" . $imageArch . ".docker.tar");
:local imageFile ($baseDir . "/" . $imageName);

:if ([:len [/file find where name=$imageFile]] = 0) do={
    :error ("找不到镜像文件: " . $imageFile . "；请上传与设备架构匹配的 tar");
};

# ------------------------- 防止覆盖现有资源 -------------------------
:if ([:len [/container find where name=$containerName]] > 0) do={
    :error "已存在同名容器 s5m-agent。为保护现有数据，脚本不会覆盖或删除它";
};

:if ([:len [/interface/veth find where name=$vethName]] > 0) do={
    :error "已存在同名 VETH。请先人工检查现有网络配置，不会覆盖";
};

:if ([:len [/ip/address find where address=($routerContainerIP . "/" . $containerPrefix)]] > 0) do={
    :error "容器网关地址已被使用。请检查网段冲突并修改现场参数";
};
:if ([:len [/ip/route find where dst-address=$containerCIDR]] > 0) do={
    :error "容器网段已存在同前缀路由。请检查网段冲突并修改现场参数";
};

# ------------------------- 持久化目录 -------------------------
:if ([:len [/file find where name=$baseDir]] = 0) do={ /file/make-directory $baseDir; };
:if ([:len [/file find where name=$rootDir]] = 0) do={ /file/make-directory $rootDir; };
:if ([:len [/file find where name=$dataDir]] = 0) do={ /file/make-directory $dataDir; };
:if ([:len [/file find where name=$tmpDir]] = 0) do={ /file/make-directory $tmpDir; };

# 在修改网络、挂载和容器前，先把 RouterOS 配置导出到外接磁盘。
:local backupPrefix ($baseDir . "/pre-s5m-agent");
:local backupSuffix 1;
:while ([:len [/file find where name=($backupPrefix . "-" . $backupSuffix . ".rsc")]] > 0) do={
    :set backupSuffix ($backupSuffix + 1);
};
:local backupName ($backupPrefix . "-" . $backupSuffix);
/export file=$backupName;
:put ("RouterOS configuration export saved: " . $backupName . ".rsc");

# /data 保存 Agent 身份、注册信息、节点配置、Mihomo 内核与回滚文件。
:local mountList "MOUNT_S5M_AGENT_DATA";
:local existingMount [/container/mounts find where list=$mountList];
:if ([:len $existingMount] > 0) do={
    :local oldSrc [/container/mounts get $existingMount src];
    :local oldDst [/container/mounts get $existingMount dst];
    :if (($oldSrc != $dataDir) || ($oldDst != "/data")) do={
        :error "发现同名但路径不同的 /data mount；为避免身份/数据错挂，已停止";
    };
} else={
    /container/mounts/add list=$mountList src=$dataDir dst=/data;
};

# RouterOS 容器临时目录必须放在外接存储。
/container/config/set tmpdir=$tmpDir;

# ------------------------- 独立容器网络 -------------------------
# 使用 RouterOS 官方 VETH + 网关 IP + masquerade 拓扑，不创建/修改现有 bridge。
/interface/veth/add name=$vethName address=($containerIP . "/" . $containerPrefix) gateway=$routerContainerIP;
/ip/address/add address=($routerContainerIP . "/" . $containerPrefix) interface=$vethName comment="S5M Agent container gateway";

# 容器出站 NAT：只匹配 S5M 专用 /30 网段。
:local outboundNATComment "S5M-Agent-managed-outbound-NAT";
:if ([:len [/ip/firewall/nat find where comment=$outboundNATComment]] = 0) do={
    /ip/firewall/nat/add chain=srcnat action=masquerade src-address=$containerCIDR out-interface-list=$wanInterfaceList comment=$outboundNATComment;
};

# 管理入口仅允许指定管理网段访问 RouterOS LAN IP:18080。
# 不创建 WAN 入口，不转发 Mihomo API 8088 或代理端口 7890。
:local managementNATComment "S5M-Agent-managed-management-DNAT";
:if ([:len [/ip/firewall/nat find where comment=$managementNATComment]] = 0) do={
    /ip/firewall/nat/add chain=dstnat action=dst-nat in-interface-list=$lanInterfaceList src-address=$managementCIDR dst-address=$routerLanIP protocol=tcp dst-port=$managementPort to-addresses=$containerIP to-ports=80 comment=$managementNATComment;
};

:local managementFilterComment "S5M-Agent-managed-management-forward";
:if ([:len [/ip/firewall/filter find where comment=$managementFilterComment]] = 0) do={
    /ip/firewall/filter/add chain=forward action=accept in-interface-list=$lanInterfaceList src-address=$managementCIDR dst-address=$containerIP protocol=tcp dst-port=80 connection-nat-state=dstnat place-before=0 comment=$managementFilterComment;
};

# ------------------------- 导入镜像 -------------------------
:put ("Importing image: " . $imageFile);
:local newContainer [/container/add name=$containerName file=$imageFile interface=$vethName root-dir=$rootDir mountlists=$mountList dns=223.5.5.5,223.6.6.6 start-on-boot=yes logging=yes];

:if ([:len $newContainer] = 0) do={
    :error "RouterOS 未返回容器 ID；请检查 /container/print 和日志";
};

:put "镜像正在导入，等待 RouterOS 完成解包……";
:local importReady false;
:for attempt from=1 to=180 do={
    :local currentStatus [/container get $newContainer status];
    :if ($currentStatus = "stopped") do={
        :set importReady true;
        :break;
    };
    :if ($currentStatus = "failed") do={
        :error "镜像导入失败；请检查 /log print where topics~container";
    };
    :delay 2s;
};

:if ($importReady = false) do={
    :error "等待镜像导入超时。容器未启动；请检查磁盘空间与 /container/print detail";
};

# ------------------------- 启动与结果 -------------------------
/container/start $newContainer;
:delay 5s;

:put "============================================================";
:put " S5M Agent 容器已提交启动";
:put ("Container: " . $containerName);
:put ("Container IP: " . $containerIP);
:put ("Management URL: http://" . $routerLanIP . ":" . $managementPort . "/");
:put ("Persistent data: " . $dataDir . " -> /data");
:put "TUN: disabled (RouterOS safe default)";
:put "Mihomo API 8088 / proxy ports: not exposed";
:put "============================================================";
:put "后续检查：";
:put "/container/print detail";
:put "/log/print where topics~\"container\"";
:put ("在管理网浏览器打开 http://" . $routerLanIP . ":" . $managementPort . "/");
:put "完成 Agent 注册后，请在主控端确认心跳与配置同步。";
:put "注意：CI/QEMU 通过不等于 RB5009 真机验收通过。";
