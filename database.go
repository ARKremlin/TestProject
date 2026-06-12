package main

import (
	"database/sql"
	"log"

	_ "github.com/lib/pq"
)

func connectDB() *sql.DB {
	connStr := "user=postgres password=2032 dbname=test sslmode=disable"
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		log.Fatal(err)
	}

	err = db.Ping()
	if err != nil {
		log.Fatal("Ошибка подключения к БД", err)
	}

	return db
}

func createTables(db *sql.DB) {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS users (
			id serial primary key,
			first_name text not null,
			last_name text not null,
			role varchar(50) not null default 'user'
		)
	`)
	if err != nil {
		log.Fatal("Ошибка создания таблицы users", err)
	}

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS auth (
			user_id integer primary key references users(id) on delete cascade,
			login varchar(50) unique not null,
			password_hash varchar(60) not null
		)
	`)
	if err != nil {
		log.Fatal("Ошибка создания таблицы auth", err)
	}

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS refresh_tokens (
			id serial primary key,
			user_id integer not null references users(id) on delete cascade,
			token_hash text not null unique,
			expires_at timestamp not null,
			created_at timestamp default now(),
			revoked boolean default false
		)
	`)
	if err != nil {
		log.Fatal("Ошибка создания таблицы refresh_tokens", err)
	}
}
