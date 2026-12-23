package com.zdzy.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.util.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/**
 * 管理 RSA 密钥并签发永久或限期授权
 *
 * @author 陶添浩
 * @since 2026/12/23 11:12:48
 */
@RestController
@RequestMapping(value = "/license", consumes = "application/json")
public class LicenseController {
    private static final Logger log = LoggerFactory.getLogger(LicenseController.class);
    private static final int KEY_BITS = 3072;
    private static final String SIGNATURE = "SHA256withRSA";
    private static final String PRIVATE_KEY = "license-private.der";
    private static final String PUBLIC_KEY = "license-public.der";

    private static final ZoneId SHANGHAI = ZoneId.of("Asia/Shanghai");
    private static final DateTimeFormatter SECOND = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss").withResolverStyle(ResolverStyle.STRICT);
    private final String protocol;
    private final Path secret;
    private final Path published;
    private final Path output;

    /**
     * 校验协议版本并设置密钥和授权文件路径
     */
    public LicenseController(@Value("${license.key-dir}") Path dir, @Value("${license.output}") Path output,
                             @Value("${license.version}") String version) {
        if (version == null || !version.matches("v[0-9]+")) {
            throw new IllegalArgumentException("license.version 必须为 v 加数字，例如 v1");
        }
        this.protocol = "license-" + version;
        this.secret = dir.resolve(PRIVATE_KEY).toAbsolutePath().normalize();
        this.published = dir.resolve(PUBLIC_KEY).toAbsolutePath().normalize();
        this.output = output.toAbsolutePath().normalize();
    }

    /**
     * 指定授权网卡和北京时间到期点
     *
     * @author 陶添浩
     * @since 2026/12/23 10:13:42
     */
    public static class Request {
        /**
         * 授权 MAC 白名单，至少一项，支持冒号、连字符或无分隔符，任一网卡匹配即可
         */
        public List<String> macAddresses;

        /**
         * 北京时间，留空永久有效，yyyy-MM-dd 当天有效，yyyy-MM-dd HH:mm:ss 从指定秒起失效
         */
        public String expireDate;
    }

    /**
     * 备份旧文件，生成新密钥对和授权文件，业务端需同步更换公钥
     */
    @PostMapping("/regenerate")
    public String regenerate(@RequestBody Request request) throws Exception {
        return issue(request, true);
    }

    /**
     * 使用现有密钥对按本次提交的完整 MAC 白名单和有效期重新签发，仅替换 license.lic
     */
    @PostMapping("/renew")
    public String renew(@RequestBody Request request) throws Exception {
        return issue(request, false);
    }

    /**
     * 按配置版本签发，验签通过后写入文件
     */
    private synchronized String issue(Request request, boolean rotate) throws Exception {
        if (request.macAddresses == null || request.macAddresses.isEmpty()) {
            throw new IllegalArgumentException("请填写 macAddresses");
        }
        String expiry = StringUtils.hasText(request.expireDate) ? request.expireDate : "";
        validateExpiry(expiry);
        List<String> addresses = request.macAddresses;
        String macs = addresses.stream().map(LicenseController::normalize).distinct().collect(Collectors.joining(","));
        String payload = protocol + "\n" + expiry + "\n" + macs + "\n";
        log.warn("【授权签发流程】开始{}", rotate ? "全量生成" : "续签");
        KeyPair keys = loadKeys(rotate);
        Signature rsa = Signature.getInstance(SIGNATURE);
        rsa.initSign(keys.getPrivate());
        rsa.update(payload.getBytes(UTF_8));
        byte[] signature = rsa.sign();
        rsa.initVerify(keys.getPublic());
        rsa.update(payload.getBytes(UTF_8));
        if (!rsa.verify(signature)) {
            throw new IllegalStateException("签名自验失败");
        }
        log.warn("【授权签发流程】签名自验通过");
        byte[] license = (payload + Base64.getEncoder().encodeToString(signature)).getBytes(UTF_8);
        Files.createDirectories(output.getParent());
        if (output.equals(secret) || output.equals(published) || Files.isSymbolicLink(output)) {
            throw new IllegalStateException("授权文件路径无效");
        }
        validateExpiry(expiry);
        if (rotate) {
            replaceAll(keys, license);
        } else {
            replace(output, license);
        }
        String result = (rotate ? "密钥和授权已生成" : "授权已更新") + "，有效期为 " + (expiry.isEmpty() ? "永久" : expiry);
        log.warn("【授权签发流程】{}", result);
        return result;
    }

    /**
     * 日期当天有效，指定秒起失效
     */
    private static void validateExpiry(String expiry) {
        if (expiry.isEmpty()) {
            return;
        }
        try {
            LocalDateTime end = expiry.length() == 10 ? LocalDate.parse(expiry).plusDays(1).atStartOfDay()
                    : LocalDateTime.parse(expiry, SECOND);
            if (!LocalDateTime.now(SHANGHAI).isBefore(end)) {
                throw new IllegalArgumentException("到期时间已过");
            }
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("到期时间应为 yyyy-MM-dd 或 yyyy-MM-dd HH:mm:ss");
        }
    }

    /**
     * 备份旧文件，换钥失败时恢复原授权
     */
    private void replaceAll(KeyPair keys, byte[] license) throws IOException {
        Files.createDirectories(secret.getParent());
        Path[] targets = {secret, published, output};
        byte[][] contents = {keys.getPrivate().getEncoded(), keys.getPublic().getEncoded(), license};
        Path backup = null;
        for (Path target : targets) {
            if (Files.exists(target, NOFOLLOW_LINKS)) {
                if (!Files.isRegularFile(target, NOFOLLOW_LINKS)) {
                    throw new IllegalStateException("密钥或授权路径无效");
                }
                if (backup == null) {
                    backup = Files.createTempDirectory(secret.getParent(), "backup-");
                    log.warn("【授权签发流程】旧文件备份目录 {}", backup.getFileName());
                }
                Files.copy(target, backup.resolve(target.getFileName()), StandardCopyOption.COPY_ATTRIBUTES);
            }
        }
        int written = 0;
        try {
            for (; written < targets.length; written++) {
                replace(targets[written], contents[written]);
            }
        } catch (IOException e) {
            while (written > 0) {
                Path target = targets[--written];
                if (backup != null && Files.exists(backup.resolve(target.getFileName()))) {
                    replace(target, Files.readAllBytes(backup.resolve(target.getFileName())));
                } else {
                    Files.deleteIfExists(target);
                }
            }
            throw e;
        }
    }

    /**
     * 在同目录写入临时文件后原子替换
     */
    private void replace(Path target, byte[] bytes) throws IOException {
        Path temp = Files.createTempFile(target.getParent(), ".license-", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(target.equals(secret) ? "rw-------" : "rw-r--r--")));
        try {
            Files.write(temp, bytes);
            Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /**
     * 返回签发失败原因
     */
    @ExceptionHandler({IllegalArgumentException.class, IllegalStateException.class, GeneralSecurityException.class})
    public ResponseEntity<String> reject(Exception e) {
        String reason = e instanceof GeneralSecurityException ? "密钥无效" : e.getMessage();
        log.warn("【授权签发流程】签发失败，原因 {}", reason);
        return ResponseEntity.status(e instanceof IllegalArgumentException ? 400 : 409).body(reason);
    }

    /**
     * 校验六字节 MAC 并统一为无分隔符的大写十六进制
     */
    private static String normalize(String address) {
        String mac = address == null ? "" : address.trim().toUpperCase(Locale.ROOT);
        if (!mac.matches("[0-9A-F]{12}|[0-9A-F]{2}([:-])[0-9A-F]{2}(\\1[0-9A-F]{2}){4}")) {
            throw new IllegalArgumentException("MAC 格式无效");
        }
        return mac.replace(":", "").replace("-", "");
    }

    /**
     * 全量生成时创建新密钥，续签时只读原密钥
     */
    private KeyPair loadKeys(boolean rotate) throws Exception {
        if (rotate) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(KEY_BITS);
            return generator.generateKeyPair();
        }
        if (!Files.isRegularFile(secret, NOFOLLOW_LINKS) || !Files.isRegularFile(published, NOFOLLOW_LINKS)
                || !Files.getPosixFilePermissions(secret).equals(PosixFilePermissions.fromString("rw-------"))) {
            throw new IllegalStateException("请恢复完整密钥对并确保 license-private.der 权限为 600");
        }
        KeyFactory factory = KeyFactory.getInstance("RSA");
        RSAPrivateKey privateKey = (RSAPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(secret)));
        RSAPublicKey publicKey = (RSAPublicKey) factory.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(published)));
        if (publicKey.getModulus().bitLength() != KEY_BITS || !publicKey.getModulus().equals(privateKey.getModulus())) {
            throw new IllegalStateException("请检查 RSA 密钥长度和配对关系");
        }
        return new KeyPair(publicKey, privateKey);
    }
}
