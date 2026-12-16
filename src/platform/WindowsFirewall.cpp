#include "platform/WindowsFirewall.h"

#ifdef _WIN32
// Windows-only: INetFwPolicy2 COM API (D-12)
// Headers: netfw.h (Windows SDK), ole32.lib, oleaut32.lib, uuid.lib
#include <windows.h>
#include <netfw.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

#include <glib.h>

namespace {

HRESULT addRule(INetFwRules* pRules, const wchar_t* name,
                NET_FW_IP_PROTOCOL proto, const wchar_t* ports) {
    if (!pRules) return E_POINTER;

    INetFwRule* pRule = nullptr;
    HRESULT hr = CoCreateInstance(__uuidof(NetFwRule), nullptr,
                                  CLSCTX_INPROC_SERVER,
                                  __uuidof(INetFwRule),
                                  reinterpret_cast<void**>(&pRule));
    if (FAILED(hr) || !pRule) return FAILED(hr) ? hr : E_FAIL;

    HRESULT firstFailure = S_OK;
    auto check = [&](HRESULT result) {
        if (FAILED(result) && SUCCEEDED(firstFailure)) firstFailure = result;
    };

    check(pRule->put_Name(SysAllocString(name)));
    check(pRule->put_Description(SysAllocString(L"AirShow service port")));
    check(pRule->put_Protocol(proto));
    check(pRule->put_LocalPorts(SysAllocString(ports)));
    check(pRule->put_Direction(NET_FW_RULE_DIR_IN));
    check(pRule->put_Action(NET_FW_ACTION_ALLOW));
    check(pRule->put_Enabled(VARIANT_TRUE));
    check(pRule->put_Profiles(NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PRIVATE));

    if (SUCCEEDED(firstFailure)) {
        firstFailure = pRules->Add(pRule);
    }
    pRule->Release();
    return firstFailure;
}

} // anonymous namespace

#endif // _WIN32

namespace airshow {

bool WindowsFirewall::registerRules() {
#ifdef _WIN32
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool uninit = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
        g_warning("WindowsFirewall: CoInitializeEx failed (hr=0x%lx).", hr);
        return false;
    }

    INetFwPolicy2* pPolicy = nullptr;
    hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr,
                          CLSCTX_INPROC_SERVER,
                          __uuidof(INetFwPolicy2),
                          reinterpret_cast<void**>(&pPolicy));
    if (FAILED(hr) || !pPolicy) {
        // D-13: access denied or COM unavailable — show actionable prompt
        g_warning("WindowsFirewall: CoCreateInstance failed (hr=0x%lx). "
                  "Firewall rules cannot be registered automatically.", hr);
        // QMessageBox shown from main.cpp based on return value false
        if (uninit) CoUninitialize();
        return false;
    }

    INetFwRules* pRules = nullptr;
    hr = pPolicy->get_Rules(&pRules);
    if (FAILED(hr) || !pRules) {
        g_warning("WindowsFirewall: INetFwPolicy2::get_Rules failed (hr=0x%lx).", hr);
        pPolicy->Release();
        if (uninit) CoUninitialize();
        return false;
    }

    bool ok = true;
    auto registerOne = [&](const wchar_t* name, NET_FW_IP_PROTOCOL proto,
                           const wchar_t* ports) {
        const HRESULT ruleHr = addRule(pRules, name, proto, ports);
        if (FAILED(ruleHr)) {
            g_warning("WindowsFirewall: failed to add rule '%ls' on port %ls (hr=0x%lx)",
                      name, ports, ruleHr);
            ok = false;
        }
    };

    registerOne(L"AirShow mDNS",     NET_FW_IP_PROTOCOL_UDP, L"5353");
    registerOne(L"AirShow SSDP",     NET_FW_IP_PROTOCOL_UDP, L"1900");
    registerOne(L"AirShow AirPlay",  NET_FW_IP_PROTOCOL_TCP, L"7000");
    registerOne(L"AirShow Cast",     NET_FW_IP_PROTOCOL_TCP, L"8009");
    registerOne(L"AirShow Protocol", NET_FW_IP_PROTOCOL_TCP, L"7400");
    registerOne(L"AirShow Web",      NET_FW_IP_PROTOCOL_TCP, L"7401");
    // Miracast: MS-MICE control channel (inbound TCP 7250) and RTP/UDP 1028.
    registerOne(L"AirShow Miracast MICE", NET_FW_IP_PROTOCOL_TCP, L"7250");
    registerOne(L"AirShow Miracast RTP",  NET_FW_IP_PROTOCOL_UDP, L"1028");

    pRules->Release();
    pPolicy->Release();
    if (uninit) CoUninitialize();
    return ok;
#else
    // D-14: Linux and macOS rely on system defaults — no firewall changes needed
    return true;
#endif
}

bool WindowsFirewall::rulesAlreadyRegistered() {
#ifdef _WIN32
    // Check QSettings first-launch flag set by AppSettings::setFirstLaunchComplete()
    // This is a fast path to skip COM/UAC on subsequent launches.
    // We rely on AppSettings::isFirstLaunch() == false meaning rules are done.
    return false;  // Caller checks AppSettings::isFirstLaunch() — see main.cpp
#else
    return true;
#endif
}

} // namespace airshow
