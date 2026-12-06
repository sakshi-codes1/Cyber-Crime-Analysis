CREATE DATABASE IF NOT EXISTS cybercrime_db
CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE cybercrime_db;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(60) NOT NULL UNIQUE,
    password_hash VARCHAR(200) NOT NULL,
    role ENUM('user','admin') NOT NULL DEFAULT 'user',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS crime_stats (
    id INT AUTO_INCREMENT PRIMARY KEY,
    year INT NOT NULL,
    category VARCHAR(100) NOT NULL,
    cases INT NOT NULL,
    source VARCHAR(255) NOT NULL,
    created_by INT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (created_by)
    REFERENCES users(id) ON DELETE SET NULL,
    UNIQUE KEY unique_year_category (year, category)
);
