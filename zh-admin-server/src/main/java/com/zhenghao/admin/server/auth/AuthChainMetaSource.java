package com.zhenghao.admin.server.auth;

import com.zhenghao.admin.server.service.SysUserService;
import org.springframework.util.AntPathMatcher;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 🙃
 * 🙃
 * 🙃
 *
 * @author:zhaozhenghao
 * @Email :736720794@qq.com
 * @date :2020/05/25 19:33
 * AuthChainMetaSource.java
 */
public class AuthChainMetaSource {

    private final AntPathMatcher antPathMatcher = new AntPathMatcher();

    /**
     * 可以直接匿名访问
     */
    private final Map<String, Set<String>> nonAuthFixedMap = new HashMap<>();
    private final List<ChainMeta> nonAuthDynamicPatterns = new ArrayList<>();

    /**
     * 需要登录token 且不权限拦截 即可访问
     */
    private final Map<String, Set<String>> authFixedMap = new HashMap<>();
    private final List<ChainMeta> authDynamicPatterns = new ArrayList<>();

    private final SysUserService sysUserService;

    public AuthChainMetaSource(SysUserService sysUserService) {
        this.sysUserService = sysUserService;
    }

    /**
     * 验证不需要登录直接放行
     * @param uri
     * @param method
     * @return
     */
    public boolean validateNonAuthFilterChain(String uri, String method) {
        if (nonAuthFixedMap.containsKey(uri) && nonAuthFixedMap.get(uri).contains(method)) {
            return true;
        }
        for (ChainMeta chainMeta : nonAuthDynamicPatterns) {
            if (antPathMatcher.match(chainMeta.getUriPattern(), uri) && method.equals(chainMeta.getMethod())) {
                return true;
            }
        }
        return false;
    }

    /**
     * 需要登录token 且不权限拦截 即可访问
     * @param uri
     * @param method
     * @return
     */
    public boolean validateAuthFilterChain(String uri, String method) {
        if (authFixedMap.containsKey(uri) && authFixedMap.get(uri).contains(method)) {
            return true;
        }
        for (ChainMeta chainMeta : authDynamicPatterns) {
            if (antPathMatcher.match(chainMeta.getUriPattern(), uri) && method.equals(chainMeta.getMethod())) {
                return true;
            }
        }
        return false;
    }

    /**
     * 验证当前uri是否为当前用户所拥有的权限
     *
     * @param uri
     * @param method
     * @param userId
     * @return
     */
    public boolean validatePermsFilterChain(String uri, String method, Long userId) {
        boolean bool = false;
        if (sysUserService.listUserPerms(userId).stream().anyMatch(sysMenuEntity -> validateRequestAuth(uri, method, sysMenuEntity.getUri(), sysMenuEntity.getMethod()))) {
            bool = true;
        }
        return bool;
    }

    /**
     * 请求权限校验
     * @param requestUri
     * @param requestMethod
     * @param uriPattern
     * @param method
     * @return
     */
    private boolean validateRequestAuth(String requestUri, String requestMethod, String uriPattern, String method) {
        return antPathMatcher.match(uriPattern, requestUri) && method.equals(requestMethod);
    }

    public void setNonAuthFilterChainMetaList(List<ChainMeta> nonAuthFilterChainMetaList) {
        if (nonAuthFilterChainMetaList != null) {
            for (ChainMeta meta : nonAuthFilterChainMetaList) {
                String uri = meta.getUriPattern();
                if (uri.contains("*") || uri.contains("{")) {
                    nonAuthDynamicPatterns.add(meta);
                } else {
                    nonAuthFixedMap.computeIfAbsent(uri, k -> new HashSet<>()).add(meta.getMethod());
                }
            }
        }
    }

    public void setAuthFilterChainMetaList(List<ChainMeta> authFilterChainMetaList) {
        if (authFilterChainMetaList != null) {
            for (ChainMeta meta : authFilterChainMetaList) {
                String uri = meta.getUriPattern();
                if (uri.contains("*") || uri.contains("{")) {
                    authDynamicPatterns.add(meta);
                } else {
                    authFixedMap.computeIfAbsent(uri, k -> new HashSet<>()).add(meta.getMethod());
                }
            }
        }
    }
}
