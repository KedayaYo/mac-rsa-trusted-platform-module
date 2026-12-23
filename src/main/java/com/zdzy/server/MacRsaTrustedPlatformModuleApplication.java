package com.zdzy.server;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * 本地授权签发服务
 *
 * @author 陶添浩
 * @since 2026/12/23 10:13:42
 */
@SpringBootApplication
public class MacRsaTrustedPlatformModuleApplication {

    /**
     * 启动本机签发接口
     */
    public static void main(String[] args) {
        SpringApplication.run(MacRsaTrustedPlatformModuleApplication.class, args);
    }
}
