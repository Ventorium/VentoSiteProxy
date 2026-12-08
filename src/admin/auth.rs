//! 认证：argon2id 密码哈希 + JWT(HS256) 会话令牌

use argon2::password_hash::PasswordHash;
use argon2::{Argon2, PasswordVerifier};
use chrono::Utc;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

pub fn verify_password(password: &str, hash: &str) -> Result<bool, String> {
    let parsed = PasswordHash::new(hash).map_err(|e| e.to_string())?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    iat: i64,
    exp: i64,
}

pub fn issue_token(secret: &str, user: &str, ttl_hours: u64) -> Result<String, String> {
    let now = Utc::now();
    let claims = Claims {
        sub: user.to_string(),
        iat: now.timestamp(),
        exp: now.timestamp() + (ttl_hours as i64) * 3600,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| e.to_string())
}

pub fn verify_token(secret: &str, token: &str) -> Result<String, String> {
    if token.trim().is_empty() {
        return Err("empty token".into());
    }
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )
    .map_err(|e| e.to_string())?;
    Ok(data.claims.sub)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 回归测试（2026-12-08 生产事故）：jsonwebtoken 10.x 必须显式启用
    /// rust_crypto/aws_lc_rs 之一，否则惰性 CryptoProvider 是 dummy 实现，
    /// 首次 encode/decode 时 panic（且发生在运行期，编译期无警告）。
    /// 本测试通过完整 encode→decode 往返触发 provider 初始化。
    #[test]
    fn jwt_roundtrip_exercises_crypto_provider() {
        let secret = "unit-test-secret";
        let tok = issue_token(secret, "admin", 12).expect("issue_token 应成功");
        assert_eq!(
            verify_token(secret, &tok).as_deref(),
            Ok("admin"),
            "同一 secret 往返应解出 sub"
        );
        assert!(
            verify_token("wrong-secret", &tok).is_err(),
            "错误 secret 必须被拒绝"
        );
        assert!(verify_token(secret, "not-a-jwt").is_err());
    }
}
