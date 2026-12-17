package com.socialtub.auth

import com.auth0.jwk.JwkProvider
import com.auth0.jwk.JwkProviderBuilder
import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.auth0.jwt.exceptions.JWTVerificationException
import java.net.URI
import java.security.interfaces.RSAPublicKey
import java.time.Instant
import java.util.concurrent.TimeUnit

data class VerifiedGoogleIdentity(
  val googleSub: String,
  val email: String,
  val emailVerified: Boolean,
  val name: String? = null,
  val picture: String? = null,
)

class TokenVerificationException(message: String) : RuntimeException(message)

interface IdTokenVerifier {
  fun verify(idToken: String): VerifiedGoogleIdentity
}

class GoogleJwksIdTokenVerifier(
  private val expectedClientIds: Set<String>,
  private val jwkProvider: JwkProvider = defaultGoogleJwkProvider(),
  private val clockSeconds: () -> Long = { Instant.now().epochSecond },
) : IdTokenVerifier {

  override fun verify(idToken: String): VerifiedGoogleIdentity {
    if (idToken.isBlank()) {
      throw TokenVerificationException("Google ID token is required")
    }
    if (expectedClientIds.isEmpty()) {
      throw TokenVerificationException("Server GOOGLE_WEB_CLIENT_ID is not configured")
    }

    val decoded =
      try {
        JWT.decode(idToken)
      } catch (e: Exception) {
        throw TokenVerificationException("Malformed Google ID token")
      }

    if (decoded.algorithm != "RS256") {
      throw TokenVerificationException("Unsupported token algorithm")
    }

    val keyId = decoded.keyId
      ?: throw TokenVerificationException("Missing Google key ID (kid) in token header")

    val publicKey =
      try {
        jwkProvider.get(keyId).publicKey as? RSAPublicKey
          ?: throw TokenVerificationException("Invalid Google public key type")
      } catch (e: TokenVerificationException) {
        throw e
      } catch (e: Exception) {
        throw TokenVerificationException("Unable to resolve Google signing key")
      }

    val algorithm = Algorithm.RSA256(publicKey, null)
    val verifiedJwt =
      try {
        JWT.require(algorithm)
          .withAnyOfAudience(*expectedClientIds.toTypedArray())
          .acceptLeeway(30)
          .build()
          .verify(idToken)
      } catch (e: JWTVerificationException) {
        throw TokenVerificationException("Google ID token verification failed: ${e.message}")
      }

    val issuer = verifiedJwt.issuer
    if (issuer !in VALID_GOOGLE_ISSUERS) {
      throw TokenVerificationException("Invalid token issuer")
    }

    val now = clockSeconds()
    val expiresAt = verifiedJwt.expiresAt?.toInstant()?.epochSecond
      ?: throw TokenVerificationException("Token missing expiration claim")
    if (expiresAt <= now) {
      throw TokenVerificationException("Google ID token has expired")
    }

    val googleSub = verifiedJwt.subject?.takeIf { it.isNotBlank() }
      ?: throw TokenVerificationException("Token missing Google subject identity")
    val email = verifiedJwt.getClaim("email").asString()?.takeIf { it.isNotBlank() }
      ?: throw TokenVerificationException("Token missing Google email claim")
    val emailVerified = verifiedJwt.getClaim("email_verified").asBoolean() ?: false
    if (!emailVerified) {
      throw TokenVerificationException("Google email is not verified")
    }

    val name = verifiedJwt.getClaim("name").asString()?.takeIf { it.isNotBlank() }
    val picture = verifiedJwt.getClaim("picture").asString()?.takeIf { it.isNotBlank() }

    return VerifiedGoogleIdentity(
      googleSub = googleSub,
      email = email,
      emailVerified = true,
      name = name,
      picture = picture,
    )
  }

  companion object {
    private val VALID_GOOGLE_ISSUERS = setOf("https://accounts.google.com", "accounts.google.com")
    private const val GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"

    fun defaultGoogleJwkProvider(): JwkProvider =
      JwkProviderBuilder(URI(GOOGLE_JWKS_URL).toURL())
        .cached(10, 12, TimeUnit.HOURS)
        .rateLimited(10, 1, TimeUnit.MINUTES)
        .build()
  }
}