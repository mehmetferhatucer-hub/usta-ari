-- Run once against the application's MySQL database before starting the updated server.
-- This migration intentionally avoids altering existing user/store/appointment tables
-- except for a session version used to revoke existing sessions after password resets.

ALTER TABLE kullanicilar
  ADD COLUMN session_version INT UNSIGNED NOT NULL DEFAULT 0,
  -- Existing accounts are treated as verified so this upgrade does not lock them out.
  -- New password registrations explicitly create unverified accounts in server.js.
  ADD COLUMN eposta_dogrulandi TINYINT(1) NOT NULL DEFAULT 1;

CREATE TABLE sifre_sifirlama_tokenlari (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  eposta VARCHAR(254) NOT NULL,
  token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  sona_erme DATETIME NOT NULL,
  olusturulma DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_sifre_sifirlama_token_hash (token_hash),
  KEY ix_sifre_sifirlama_eposta_olusturulma (eposta, olusturulma),
  KEY ix_sifre_sifirlama_sona_erme (sona_erme)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE eposta_dogrulama_tokenlari (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  eposta VARCHAR(254) NOT NULL,
  token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  sona_erme DATETIME NOT NULL,
  olusturulma DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_eposta_dogrulama_token_hash (token_hash),
  KEY ix_eposta_dogrulama_eposta_olusturulma (eposta, olusturulma),
  KEY ix_eposta_dogrulama_sona_erme (sona_erme)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
