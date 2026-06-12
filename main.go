package main

import (
	"log"
	"net/http"
)

func main() {
	db := connectDB()
	defer db.Close()
	createTables(db)

	InitHandlers(db)

	// Публичные маршруты
	http.HandleFunc("/register", RegisterController)
	http.HandleFunc("/login", LoginController)

	// Защищённые (требуют access токен)
	http.HandleFunc("/users", AuthMiddleware(GetAllUsersController))
	http.HandleFunc("/users/find", AuthMiddleware(FindUserController))
	http.HandleFunc("/users/update-role", AuthMiddleware(UpdateRoleController))
	http.HandleFunc("/users/delete", AuthMiddleware(DeleteUserController))

	// Refresh и logout (работают с refresh токеном из cookie)
	http.HandleFunc("/refresh", RefreshController)
	http.HandleFunc("/logout", LogoutController)

	log.Println("Сервер запущен на :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
