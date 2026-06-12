package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"
)

// СТРУКТУРЫ

type User struct {
	Id        int    `json:"id"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Role      string `json:"role"`
}

type Auth struct {
	UserId       int    `json:"user_id"`
	Login        string `json:"login"`
	PasswordHash string `json:"-"`
}

// ГЛОБАЛЬНАЯ ПЕРЕМЕННАЯ ДЛЯ БД
var dbForControllers *sql.DB

func InitHandlers(db *sql.DB) {
	dbForControllers = db
}

// ВАЛИДАЦИЯ

func isValidName(name string) bool {
	if len(name) == 0 {
		return false
	}
	for _, ch := range name {
		if !((ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= 'а' && ch <= 'я') ||
			(ch >= 'А' && ch <= 'Я') ||
			ch == 'ё' || ch == 'Ё' ||
			ch == ' ' || ch == '-') {
			return false
		}
	}
	return true
}

func isValidLogin(login string) bool {
	if len(login) < 3 || len(login) > 50 {
		return false
	}
	for _, ch := range login {
		if !((ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '_' || ch == '.') {
			return false
		}
	}
	return true
}

func isValidPassword(password string) bool {
	return len(password) >= 6
}

func isValidRole(role string) bool {
	return role == "user" || role == "admin" || role == "moderator"
}

// КОНТРОЛЛЕРЫ

func RegisterController(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Только POST", http.StatusMethodNotAllowed)
		return
	}

	var input struct {
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
		Login     string `json:"login"`
		Password  string `json:"password"`
		Role      string `json:"role"`
	}

	err := json.NewDecoder(r.Body).Decode(&input)
	if err != nil {
		http.Error(w, "Неверный формат JSON", http.StatusBadRequest)
		return
	}

	if input.Role == "" {
		input.Role = "user"
	}

	if !isValidName(input.FirstName) {
		http.Error(w, "Неверное имя", http.StatusBadRequest)
		return
	}
	if !isValidName(input.LastName) {
		http.Error(w, "Неверная фамилия", http.StatusBadRequest)
		return
	}
	if !isValidLogin(input.Login) {
		http.Error(w, "Логин 3-50 символов (буквы, цифры, _, .)", http.StatusBadRequest)
		return
	}
	if !isValidPassword(input.Password) {
		http.Error(w, "Пароль минимум 6 символов", http.StatusBadRequest)
		return
	}
	if !isValidRole(input.Role) {
		http.Error(w, "Роль может быть: user, admin, moderator", http.StatusBadRequest)
		return
	}

	var exists bool
	err = dbForControllers.QueryRow("SELECT EXISTS(SELECT 1 FROM auth WHERE login=$1)", input.Login).Scan(&exists)
	if err != nil {
		http.Error(w, "Ошибка БД", http.StatusInternalServerError)
		return
	}

	if exists {
		http.Error(w, "Логин уже занят", http.StatusConflict)
		return
	}

	log.Printf("Регистрация пользователя: login='%s'", input.Login)

	hashed, err := hashPassword(input.Password)
	if err != nil {
		http.Error(w, "Ошибка хэширования", http.StatusInternalServerError)
		return
	}

	tx, err := dbForControllers.Begin()
	if err != nil {
		http.Error(w, "Ошибка БД", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()

	var userId int
	err = tx.QueryRow(
		"INSERT INTO users (first_name, last_name, role) VALUES ($1, $2, $3) RETURNING id",
		input.FirstName, input.LastName, input.Role,
	).Scan(&userId)

	if err != nil {
		log.Printf("Ошибка вставки в users: %v", err)
		http.Error(w, fmt.Sprintf("Ошибка сохранения пользователя: %v", err), http.StatusInternalServerError)
		return
	}

	_, err = tx.Exec(
		"INSERT INTO auth (user_id, login, password_hash) VALUES ($1, $2, $3)",
		userId, input.Login, hashed,
	)

	if err != nil {
		http.Error(w, "Ошибка сохранения авторизации", http.StatusInternalServerError)
		return
	}

	err = tx.Commit()
	if err != nil {
		http.Error(w, "Ошибка БД", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":         userId,
		"first_name": input.FirstName,
		"last_name":  input.LastName,
		"login":      input.Login,
		"role":       input.Role,
		"message":    "Регистрация успешна",
	})
}

func LoginController(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Только POST", http.StatusMethodNotAllowed)
		return
	}

	var input struct {
		Login    string `json:"login"`
		Password string `json:"password"`
	}

	err := json.NewDecoder(r.Body).Decode(&input)
	if err != nil {
		log.Printf("Ошибка парсинга JSON: %v", err)
		http.Error(w, "Неверный JSON", http.StatusBadRequest)
		return
	}

	log.Printf("Попытка входа: login='%s'", input.Login)

	if !isValidLogin(input.Login) {
		log.Printf("Неверный формат логина: %s", input.Login)
		http.Error(w, "Неверный формат логина", http.StatusBadRequest)
		return
	}
	if !isValidPassword(input.Password) {
		log.Printf("Неверный формат пароля для login='%s'", input.Login)
		http.Error(w, "Неверный формат пароля", http.StatusBadRequest)
		return
	}

	var user User
	var auth Auth

	query := `
		SELECT u.id, u.first_name, u.last_name, u.role, a.user_id, a.login, a.password_hash
		FROM users u
		JOIN auth a ON u.id = a.user_id
		WHERE a.login = $1
	`

	err = dbForControllers.QueryRow(query, input.Login).Scan(
		&user.Id, &user.FirstName, &user.LastName, &user.Role,
		&auth.UserId, &auth.Login, &auth.PasswordHash,
	)

	if err == sql.ErrNoRows {
		log.Printf("Пользователь с логином '%s' не найден в БД", input.Login)
		http.Error(w, "Неверный логин или пароль", http.StatusUnauthorized)
		return
	}
	if err != nil {
		log.Printf("Ошибка БД: %v", err)
		http.Error(w, "Ошибка БД", http.StatusInternalServerError)
		return
	}

	log.Printf("Пользователь найден: ID=%d, Login=%s", user.Id, auth.Login)

	if !checkPasswordHash(input.Password, auth.PasswordHash) {
		log.Printf("Пароль не совпадает для пользователя %s", input.Login)
		http.Error(w, "Неверный логин или пароль", http.StatusUnauthorized)
		return
	}

	accessToken, err := generateAccessToken(user.Id, user.Role)
	if err != nil {
		http.Error(w, "Ошибка создания токена", http.StatusInternalServerError)
		return
	}

	refreshToken, refreshHash, err := generateRefreshToken()
	if err != nil {
		http.Error(w, "Ошибка создания refresh токена", http.StatusInternalServerError)
		return
	}

	err = storeRefreshToken(user.Id, refreshHash, 7*24*time.Hour)
	if err != nil {
		http.Error(w, "Ошибка сохранения refresh токена", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    refreshToken,
		HttpOnly: true,
		Secure:   false,
		SameSite: http.SameSiteStrictMode,
		Path:     "/refresh",
		MaxAge:   7 * 24 * 3600,
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message":      "Авторизация успешна",
		"user_id":      user.Id,
		"first_name":   user.FirstName,
		"last_name":    user.LastName,
		"login":        auth.Login,
		"role":         user.Role,
		"access_token": accessToken,
	})

	log.Printf("Успешный вход для пользователя %s (ID=%d)", input.Login, user.Id)
}

func GetAllUsersController(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Только GET", http.StatusMethodNotAllowed)
		return
	}

	rows, err := dbForControllers.Query("SELECT id, first_name, last_name, role FROM users")
	if err != nil {
		http.Error(w, "Ошибка БД", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var u User
		err = rows.Scan(&u.Id, &u.FirstName, &u.LastName, &u.Role)
		if err != nil {
			http.Error(w, "Ошибка чтения", http.StatusInternalServerError)
			return
		}
		users = append(users, u)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(users)
}

func FindUserController(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Только GET", http.StatusMethodNotAllowed)
		return
	}

	login := r.URL.Query().Get("login")
	if login == "" {
		http.Error(w, "Параметр login обязателен", http.StatusBadRequest)
		return
	}

	var u User
	var a Auth

	query := `
		SELECT u.id, u.first_name, u.last_name, u.role, a.user_id, a.login
		FROM users u
		JOIN auth a ON u.id = a.user_id
		WHERE a.login = $1
	`

	err := dbForControllers.QueryRow(query, login).Scan(
		&u.Id, &u.FirstName, &u.LastName, &u.Role,
		&a.UserId, &a.Login,
	)

	if err == sql.ErrNoRows {
		http.Error(w, "Пользователь не найден", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Ошибка БД", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(u)
}

func UpdateRoleController(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch {
		http.Error(w, "Только PATCH", http.StatusMethodNotAllowed)
		return
	}

	idStr := r.URL.Query().Get("id")
	if idStr == "" {
		http.Error(w, "Параметр id обязателен", http.StatusBadRequest)
		return
	}

	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "id должен быть числом", http.StatusBadRequest)
		return
	}

	var input struct {
		Role string `json:"role"`
	}

	err = json.NewDecoder(r.Body).Decode(&input)
	if err != nil {
		http.Error(w, "Неверный JSON", http.StatusBadRequest)
		return
	}

	if !isValidRole(input.Role) {
		http.Error(w, "Роль может быть: user, admin, moderator", http.StatusBadRequest)
		return
	}

	result, err := dbForControllers.Exec(
		"UPDATE users SET role = $1 WHERE id = $2",
		input.Role, id,
	)

	if err != nil {
		http.Error(w, "Ошибка БД", http.StatusInternalServerError)
		return
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, "Пользователь не найден", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"message": "Роль обновлена",
		"role":    input.Role,
	})
}

func DeleteUserController(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "Только DELETE", http.StatusMethodNotAllowed)
		return
	}

	idStr := r.URL.Query().Get("id")
	if idStr == "" {
		http.Error(w, "Параметр id обязателен", http.StatusBadRequest)
		return
	}

	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "id должен быть числом", http.StatusBadRequest)
		return
	}

	result, err := dbForControllers.Exec("DELETE FROM users WHERE id = $1", id)
	if err != nil {
		http.Error(w, "Ошибка БД", http.StatusInternalServerError)
		return
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, "Пользователь не найден", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"message": "Пользователь удалён"})
}

func RefreshController(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Only POST", http.StatusMethodNotAllowed)
		return
	}
	cookie, err := r.Cookie("refresh_token")
	if err != nil {
		http.Error(w, "Missing refresh token", http.StatusUnauthorized)
		return
	}
	refreshToken := cookie.Value

	userID, valid := validateRefreshToken(refreshToken)
	if !valid {
		http.Error(w, "Invalid or expired refresh token", http.StatusUnauthorized)
		return
	}

	var role string
	err = dbForControllers.QueryRow(`SELECT role FROM users WHERE id = $1`, userID).Scan(&role)
	if err != nil {
		http.Error(w, "User not found", http.StatusInternalServerError)
		return
	}

	newAccessToken, err := generateAccessToken(userID, role)
	if err != nil {
		http.Error(w, "Token generation error", http.StatusInternalServerError)
		return
	}

	revokeRefreshToken(refreshToken)

	newRefreshToken, newRefreshHash, err := generateRefreshToken()
	if err != nil {
		http.Error(w, "Refresh token generation error", http.StatusInternalServerError)
		return
	}
	err = storeRefreshToken(userID, newRefreshHash, 7*24*time.Hour)
	if err != nil {
		http.Error(w, "Failed to store refresh token", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    newRefreshToken,
		HttpOnly: true,
		Secure:   false,
		SameSite: http.SameSiteStrictMode,
		Path:     "/refresh",
		MaxAge:   7 * 24 * 3600,
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"access_token": newAccessToken,
	})
}

func LogoutController(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Only POST", http.StatusMethodNotAllowed)
		return
	}
	cookie, err := r.Cookie("refresh_token")
	if err == nil {
		revokeRefreshToken(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    "",
		HttpOnly: true,
		MaxAge:   -1,
		Path:     "/refresh",
	})
	w.Write([]byte("Logged out"))
}
