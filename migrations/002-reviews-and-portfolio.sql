-- Apply once after backing up the database.
-- Reviews are tied to a completed appointment and only published after shop approval.
CREATE TABLE IF NOT EXISTS degerlendirmeler (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  randevu_id BIGINT UNSIGNED NOT NULL,
  musteri_id BIGINT UNSIGNED NOT NULL,
  dukkan_id BIGINT UNSIGNED NOT NULL,
  puan TINYINT UNSIGNED NOT NULL,
  yorum VARCHAR(1000) NOT NULL,
  durum ENUM('Beklemede', 'Yayinda', 'Reddedildi') NOT NULL DEFAULT 'Beklemede',
  olusturulma_tarihi TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  guncellenme_tarihi TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_degerlendirmeler_randevu (randevu_id),
  KEY ix_degerlendirmeler_dukkan_durum (dukkan_id, durum, olusturulma_tarihi),
  KEY ix_degerlendirmeler_musteri (musteri_id, olusturulma_tarihi)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS dukkan_portfolyo (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  dukkan_id BIGINT UNSIGNED NOT NULL,
  dosya_adi CHAR(36) NOT NULL,
  aciklama VARCHAR(160) NOT NULL DEFAULT '',
  olusturulma_tarihi TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_dukkan_portfolyo_dosya (dosya_adi),
  KEY ix_dukkan_portfolyo_dukkan (dukkan_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
