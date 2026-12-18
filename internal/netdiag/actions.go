package netdiag

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
)

// ActionResult summarizes the execution of a user-triggered system action.
type ActionResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// ExecuteAction runs safe, user-initiated macOS helper actions.
func ExecuteAction(ctx context.Context, actionID, param string) (ActionResult, error) {
	switch actionID {
	case "open_router":
		return openRouterAdmin(ctx, param)
	case "open_location_settings":
		return openSystemSettings(ctx, "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices", "已打开系统「定位服务」设置")
	case "open_bluetooth_settings":
		return openSystemSettings(ctx, "x-apple.systempreferences:com.apple.preference.security?Privacy_Bluetooth", "已打开系统「蓝牙权限」设置")
	case "open_local_network_settings":
		return openSystemSettings(ctx, "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork", "已打开系统「本地网络权限」设置")
	case "open_proxy_settings":
		return openSystemSettings(ctx, "x-apple.systempreferences:com.apple.Network-Settings.extension", "已打开系统「网络」设置")
	case "open_wifi_settings":
		return openSystemSettings(ctx, "x-apple.systempreferences:com.apple.wifi-settings-extension", "已打开系统「Wi-Fi」设置")
	case "disable_dead_proxy":
		return disableDeadSystemProxy(ctx, param)
	case "flush_dns":
		return flushDNSCache(ctx)
	default:
		return ActionResult{OK: false, Message: "未知操作: " + actionID}, fmt.Errorf("unknown action: %s", actionID)
	}
}

func openRouterAdmin(ctx context.Context, gatewayIP string) (ActionResult, error) {
	ip := net.ParseIP(strings.TrimSpace(gatewayIP)).To4()
	if ip == nil || (!ip.IsPrivate() && !ip.IsLinkLocalUnicast()) {
		return ActionResult{OK: false, Message: "网关 IP 无效或非局域网私有地址，已拒绝打开"}, fmt.Errorf("invalid private gateway IP: %q", gatewayIP)
	}
	url := "http://" + ip.String()
	if err := exec.CommandContext(ctx, "open", url).Run(); err != nil {
		return ActionResult{OK: false, Message: "无法打开浏览器: " + err.Error()}, err
	}
	return ActionResult{OK: true, Message: "已在默认浏览器中打开路由器管理页 " + url}, nil
}

func openSystemSettings(ctx context.Context, uri, successMsg string) (ActionResult, error) {
	if err := exec.CommandContext(ctx, "open", uri).Run(); err != nil {
		// Fallback to System Settings main app
		_ = exec.CommandContext(ctx, "open", "-a", "System Settings").Run()
		return ActionResult{OK: true, Message: "已打开「系统设置」"}, nil
	}
	return ActionResult{OK: true, Message: successMsg}, nil
}

func disableDeadSystemProxy(ctx context.Context, serviceName string) (ActionResult, error) {
	svc := strings.TrimSpace(serviceName)
	if svc == "" {
		svc = "Wi-Fi"
	}
	cmds := [][]string{
		{"-setwebproxystate", svc, "off"},
		{"-setsecurewebproxystate", svc, "off"},
		{"-setsocksfirewallproxystate", svc, "off"},
		{"-setautoproxystate", svc, "off"},
	}
	for _, args := range cmds {
		if out, err := exec.CommandContext(ctx, "networksetup", args...).CombinedOutput(); err != nil {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = err.Error()
			}
			return ActionResult{OK: false, Message: "关闭系统代理失败: " + msg}, err
		}
	}
	return ActionResult{OK: true, Message: fmt.Sprintf("已关闭网络服务「%s」的 HTTP/HTTPS/SOCKS/PAC 系统代理", svc)}, nil
}

func flushDNSCache(ctx context.Context) (ActionResult, error) {
	if err := exec.CommandContext(ctx, "dscacheutil", "-flushcache").Run(); err != nil {
		return ActionResult{OK: false, Message: "刷新 DNS 目录缓存失败: " + err.Error()}, err
	}
	// Best-effort mDNSResponder HUP without forcing sudo password prompt unless needed
	_ = exec.CommandContext(ctx, "killall", "-HUP", "mDNSResponder").Run()
	return ActionResult{OK: true, Message: "已执行 dscacheutil -flushcache 清理本机 DNS 缓存（如需强制重启系统 mDNSResponder 可在终端运行 sudo killall -HUP mDNSResponder）"}, nil
}
