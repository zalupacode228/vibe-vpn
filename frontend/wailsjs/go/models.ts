export namespace main {
	
	export class FileResult {
	    content: string;
	    file_name: string;
	
	    static createFrom(source: any = {}) {
	        return new FileResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.content = source["content"];
	        this.file_name = source["file_name"];
	    }
	}

}

export namespace models {
	
	export class AppRule {
	    path: string;
	    name: string;
	    display?: string;
	    category?: string;
	    enabled: boolean;
	    is_enabled?: boolean;
	    is_custom?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new AppRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.name = source["name"];
	        this.display = source["display"];
	        this.category = source["category"];
	        this.enabled = source["enabled"];
	        this.is_enabled = source["is_enabled"];
	        this.is_custom = source["is_custom"];
	    }
	}
	export class TrafficStats {
	    connected: boolean;
	    down_speed: number;
	    up_speed: number;
	    total_down: number;
	    total_up: number;
	    ping: number;
	    ip: string;
	    node_name: string;
	    mode: string;
	    warp_failed: boolean;
	
	    static createFrom(source: any = {}) {
	        return new TrafficStats(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.connected = source["connected"];
	        this.down_speed = source["down_speed"];
	        this.up_speed = source["up_speed"];
	        this.total_down = source["total_down"];
	        this.total_up = source["total_up"];
	        this.ping = source["ping"];
	        this.ip = source["ip"];
	        this.node_name = source["node_name"];
	        this.mode = source["mode"];
	        this.warp_failed = source["warp_failed"];
	    }
	}
	export class Subscription {
	    id: string;
	    name: string;
	    url: string;
	    updated_at: string;
	    count: number;
	    upload: number;
	    download: number;
	    total: number;
	    expire: number;
	    has_userinfo: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Subscription(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.url = source["url"];
	        this.updated_at = source["updated_at"];
	        this.count = source["count"];
	        this.upload = source["upload"];
	        this.download = source["download"];
	        this.total = source["total"];
	        this.expire = source["expire"];
	        this.has_userinfo = source["has_userinfo"];
	    }
	}
	export class Node {
	    id: string;
	    name: string;
	    protocol: string;
	    protocol_label?: string;
	    server: string;
	    port: number;
	    uuid?: string;
	    password?: string;
	    flow?: string;
	    security?: string;
	    sni?: string;
	    fp?: string;
	    pbk?: string;
	    sid?: string;
	    spx?: string;
	    alpn?: string[];
	    path?: string;
	    host?: string;
	    service_name?: string;
	    network?: string;
	    mode?: string;
	    encryption?: string;
	    insecure?: boolean;
	    obfs?: string;
	    obfs_password?: string;
	    server_ports?: string[];
	    plugin?: string;
	    plugin_opts?: string;
	    subscription_id?: string;
	    subscription_name?: string;
	    ping: number;
	    country?: string;
	    private_key?: string;
	    peer_public_key?: string;
	    preshared_key?: string;
	    local_address?: string;
	    mtu?: number;
	    reserved?: number[];
	    raw_outbound?: Record<string, any>;
	    awg?: Record<string, any>;
	    jc?: number;
	    jmin?: number;
	    jmax?: number;
	    s1?: number;
	    s2?: number;
	    s3?: number;
	    s4?: number;
	    h1?: number;
	    h2?: number;
	    h3?: number;
	    h4?: number;
	    i1?: string;
	
	    static createFrom(source: any = {}) {
	        return new Node(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.protocol = source["protocol"];
	        this.protocol_label = source["protocol_label"];
	        this.server = source["server"];
	        this.port = source["port"];
	        this.uuid = source["uuid"];
	        this.password = source["password"];
	        this.flow = source["flow"];
	        this.security = source["security"];
	        this.sni = source["sni"];
	        this.fp = source["fp"];
	        this.pbk = source["pbk"];
	        this.sid = source["sid"];
	        this.spx = source["spx"];
	        this.alpn = source["alpn"];
	        this.path = source["path"];
	        this.host = source["host"];
	        this.service_name = source["service_name"];
	        this.network = source["network"];
	        this.mode = source["mode"];
	        this.encryption = source["encryption"];
	        this.insecure = source["insecure"];
	        this.obfs = source["obfs"];
	        this.obfs_password = source["obfs_password"];
	        this.server_ports = source["server_ports"];
	        this.plugin = source["plugin"];
	        this.plugin_opts = source["plugin_opts"];
	        this.subscription_id = source["subscription_id"];
	        this.subscription_name = source["subscription_name"];
	        this.ping = source["ping"];
	        this.country = source["country"];
	        this.private_key = source["private_key"];
	        this.peer_public_key = source["peer_public_key"];
	        this.preshared_key = source["preshared_key"];
	        this.local_address = source["local_address"];
	        this.mtu = source["mtu"];
	        this.reserved = source["reserved"];
	        this.raw_outbound = source["raw_outbound"];
	        this.awg = source["awg"];
	        this.jc = source["jc"];
	        this.jmin = source["jmin"];
	        this.jmax = source["jmax"];
	        this.s1 = source["s1"];
	        this.s2 = source["s2"];
	        this.s3 = source["s3"];
	        this.s4 = source["s4"];
	        this.h1 = source["h1"];
	        this.h2 = source["h2"];
	        this.h3 = source["h3"];
	        this.h4 = source["h4"];
	        this.i1 = source["i1"];
	    }
	}
	export class CustomList {
	    id: string;
	    name: string;
	    url?: string;
	    action?: string;
	    rule_type?: string;
	    outbound?: string;
	    enabled: boolean;
	    domains?: string[];
	    ips?: string[];
	    manual_domains?: string[];
	    manual_ips?: string[];
	    count: number;
	    last_updated?: string;
	    updated_at?: string;
	
	    static createFrom(source: any = {}) {
	        return new CustomList(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.url = source["url"];
	        this.action = source["action"];
	        this.rule_type = source["rule_type"];
	        this.outbound = source["outbound"];
	        this.enabled = source["enabled"];
	        this.domains = source["domains"];
	        this.ips = source["ips"];
	        this.manual_domains = source["manual_domains"];
	        this.manual_ips = source["manual_ips"];
	        this.count = source["count"];
	        this.last_updated = source["last_updated"];
	        this.updated_at = source["updated_at"];
	    }
	}
	export class Settings {
	    language?: string;
	    theme?: string;
	    split_mode: string;
	    active_node_id?: string;
	    privacy_blur: boolean;
	    auto_start: boolean;
	    minimize_to_tray: boolean;
	    strict_route: boolean;
	    bypass_lan: boolean;
	    bypass_ru: boolean;
	    adblock: boolean;
	    custom_lists?: CustomList[];
	    mtu?: number;
	    tun_mtu?: number;
	    remote_dns?: string;
	    direct_dns?: string;
	    user_agent?: string;
	    hwid?: string;
	    auto_update_subs: boolean;
	    auto_update_interval_hours?: number;
	    kill_switch: boolean;
	    block_ipv6: boolean;
	    warp_detour: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Settings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.language = source["language"];
	        this.theme = source["theme"];
	        this.split_mode = source["split_mode"];
	        this.active_node_id = source["active_node_id"];
	        this.privacy_blur = source["privacy_blur"];
	        this.auto_start = source["auto_start"];
	        this.minimize_to_tray = source["minimize_to_tray"];
	        this.strict_route = source["strict_route"];
	        this.bypass_lan = source["bypass_lan"];
	        this.bypass_ru = source["bypass_ru"];
	        this.adblock = source["adblock"];
	        this.custom_lists = this.convertValues(source["custom_lists"], CustomList);
	        this.mtu = source["mtu"];
	        this.tun_mtu = source["tun_mtu"];
	        this.remote_dns = source["remote_dns"];
	        this.direct_dns = source["direct_dns"];
	        this.user_agent = source["user_agent"];
	        this.hwid = source["hwid"];
	        this.auto_update_subs = source["auto_update_subs"];
	        this.auto_update_interval_hours = source["auto_update_interval_hours"];
	        this.kill_switch = source["kill_switch"];
	        this.block_ipv6 = source["block_ipv6"];
	        this.warp_detour = source["warp_detour"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class BootstrapData {
	    settings: Settings;
	    nodes: Node[];
	    subscriptions: Subscription[];
	    active_node_id: string;
	    app_version: string;
	    system_language: string;
	    is_admin: boolean;
	    traffic_stats: TrafficStats;
	
	    static createFrom(source: any = {}) {
	        return new BootstrapData(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.settings = this.convertValues(source["settings"], Settings);
	        this.nodes = this.convertValues(source["nodes"], Node);
	        this.subscriptions = this.convertValues(source["subscriptions"], Subscription);
	        this.active_node_id = source["active_node_id"];
	        this.app_version = source["app_version"];
	        this.system_language = source["system_language"];
	        this.is_admin = source["is_admin"];
	        this.traffic_stats = this.convertValues(source["traffic_stats"], TrafficStats);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ConnectionItem {
	    id: string;
	    destination: string;
	    rule: string;
	    down_speed: string;
	    up_speed: string;
	
	    static createFrom(source: any = {}) {
	        return new ConnectionItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.destination = source["destination"];
	        this.rule = source["rule"];
	        this.down_speed = source["down_speed"];
	        this.up_speed = source["up_speed"];
	    }
	}
	export class ConnectionGroup {
	    process: string;
	    count: number;
	    down_speed: string;
	    up_speed: string;
	    children: ConnectionItem[];
	
	    static createFrom(source: any = {}) {
	        return new ConnectionGroup(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.process = source["process"];
	        this.count = source["count"];
	        this.down_speed = source["down_speed"];
	        this.up_speed = source["up_speed"];
	        this.children = this.convertValues(source["children"], ConnectionItem);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	
	export class ProcessInfo {
	    name: string;
	    path: string;
	    category: string;
	    enabled: boolean;
	    icon?: string;
	
	    static createFrom(source: any = {}) {
	        return new ProcessInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.path = source["path"];
	        this.category = source["category"];
	        this.enabled = source["enabled"];
	        this.icon = source["icon"];
	    }
	}
	
	
	
	export class UpdateInfo {
	    available: boolean;
	    current_version: string;
	    latest_version: string;
	    release_notes: string;
	    download_url: string;
	    asset_size: number;
	    published_at: string;
	
	    static createFrom(source: any = {}) {
	        return new UpdateInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.available = source["available"];
	        this.current_version = source["current_version"];
	        this.latest_version = source["latest_version"];
	        this.release_notes = source["release_notes"];
	        this.download_url = source["download_url"];
	        this.asset_size = source["asset_size"];
	        this.published_at = source["published_at"];
	    }
	}

}

