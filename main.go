package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/crypto/bcrypt"
)

const (
	DbDSN = "postgres://username:password@localhost:5432/auth_db?sslmode=disable"
	Port  = ":8080"
)

var jwtKey = []byte("chiave-super-segreta")

type RegisterRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type Env struct {
	db *sql.DB
}

type CustomClaims struct {
	Email string `json:"email"`
	Role  string `json:"role"`
	jwt.RegisteredClaims
}

func main() {
	db, err := sql.Open("pgx", DbDSN)
	if err != nil {
		log.Fatalf("Errore configurazione DB: %v", err)
	}
	defer db.Close()

	env := &Env{db: db}
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/register", env.registerHandler)
	mux.HandleFunc("POST /api/login", env.loginHandler)
	mux.HandleFunc("POST /api/register/admin", env.adminRegisterHandler)

	fmt.Printf("Identity Service (HTTP) pronto sulla porta %s\n", Port)
	log.Fatal(http.ListenAndServe(Port, mux))
}
func (env *Env) adminRegisterHandler(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		http.Error(w, "Token assente", http.StatusBadRequest)
		return
	}
	if !strings.HasPrefix(auth, "Bearer ") {
		http.Error(w, "Token non valido", http.StatusBadRequest)
		return
	}

	tokenstr := auth[7:]
	claims := &CustomClaims{}

	token, err := jwt.ParseWithClaims(tokenstr, claims, func(token *jwt.Token) (interface{}, error) { return jwtKey, nil })
	if err != nil || !token.Valid {
		http.Error(w, "Errore nella validazione del token", http.StatusInternalServerError)
		return
	}

	if claims.Role != "admin" {
		http.Error(w, "Operazione non autorizzata", http.StatusForbidden)
		return
	}

	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON non valido", http.StatusBadRequest)
		return
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "Errore interno", http.StatusInternalServerError)
		return
	}

	query := `INSERT INTO users (email, password_hash, ruolo) VALUES ($1, $2, 'admin')`
	_, err = env.db.Exec(query, req.Email, string(hashedPassword))
	if err != nil {
		http.Error(w, "Email già registrata o errore del server", http.StatusConflict)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"status": "utente registrato"})

}

func (env *Env) registerHandler(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON non valido", http.StatusBadRequest)
		return
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "Errore interno", http.StatusInternalServerError)
		return
	}

	query := `INSERT INTO users (email, password_hash, ruolo) VALUES ($1, $2, 'user')`
	_, err = env.db.Exec(query, req.Email, string(hashedPassword))
	if err != nil {
		http.Error(w, "Email già registrata o errore del server", http.StatusConflict)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"status": "utente registrato"})
}

func (env *Env) loginHandler(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON non valido", http.StatusBadRequest)
		return
	}

	var storedHash string
	var userRole string

	query := `SELECT password_hash, ruolo FROM users WHERE email = $1`
	err := env.db.QueryRow(query, req.Email).Scan(&storedHash, &userRole)
	if err != nil {
		http.Error(w, "Credenziali errate", http.StatusUnauthorized)
		return
	}

	err = bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(req.Password))
	if err != nil {
		http.Error(w, "Credenziali errate", http.StatusUnauthorized)
		return
	}

	expirationTime := time.Now().Add(2 * time.Hour)

	claims := &CustomClaims{
		Email: req.Email,
		Role:  userRole,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	tokenString, err := token.SignedString(jwtKey)
	if err != nil {
		http.Error(w, "Errore nella generazione del token", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"token": tokenString,
		"role":  userRole,
	})
}
