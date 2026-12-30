import type {OnHeadersReceivedListenerDetails} from "electron";
import {APP_PAGE, CHECK_AUTH_PAGE, SETTINGS_PAGE, WINDOW_PAGE} from "../shared/pagePaths";
import type {KernelTarget} from "../shared/types";
import {isAllowedRemoteIframeURL} from "./remoteKernel";

// 嵌入页面需要跨域资源与远端文档自身的 CSP，其余响应头保持原样。
// 远端内核只在自身文档路径上保留 CSP，静态资源不保留，否则内联脚本会被拦截。
const createResponseHeaderFilter = (kernelTarget: KernelTarget) =>
    (details: OnHeadersReceivedListenerDetails,
        cb: (response: {responseHeaders: Record<string, string[]>}) => void): void => {
        const responseHeaders = details.responseHeaders || {};
        const responseURL = URL.parse(details.url);
        if (kernelTarget.mode === "remote" && details.resourceType === "subFrame" &&
            isAllowedRemoteIframeURL(responseURL, kernelTarget)) {
            // 保留站点的嵌入规则，并限制子框架打开窗口、导航顶层页面或嵌入其他页面。
            const csp = Object.keys(responseHeaders).find(key => key.toLowerCase() === "content-security-policy") ||
                "Content-Security-Policy";
            responseHeaders[csp] = [...(responseHeaders[csp] || []),
                "sandbox allow-scripts allow-same-origin allow-presentation; frame-src 'none'; object-src 'none'; worker-src 'none'"];
            cb({responseHeaders});
            return;
        }
        // 协议处理器转发请求时会再经过响应头过滤，此时可能没有原始的子框架信息。
        if (kernelTarget.mode === "remote" && kernelTarget.allowedIframeOrigins?.length &&
            responseURL?.origin !== kernelTarget.origin) {
            cb({responseHeaders});
            return;
        }
        const preserveRemoteDocumentCSP = kernelTarget.mode === "remote" && responseURL?.origin === kernelTarget.origin &&
            [CHECK_AUTH_PAGE, APP_PAGE, WINDOW_PAGE, SETTINGS_PAGE].includes(responseURL.pathname);
        for (const key in responseHeaders) {
            if ("x-frame-options" === key.toLowerCase()) {
                delete responseHeaders[key];
            } else if ("content-security-policy" === key.toLowerCase()) {
                if (!preserveRemoteDocumentCSP) {
                    delete responseHeaders[key];
                }
            }
        }
        cb({responseHeaders});
    };

export {createResponseHeaderFilter};
