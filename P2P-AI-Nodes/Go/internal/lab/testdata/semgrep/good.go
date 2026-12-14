package fixture

import (
	"database/sql"
	"fmt"
	"log"
	"os/exec"
)

func good(db *sql.DB, id string) {
	db.Query("SELECT * FROM t WHERE id=$1", id)
	log.Println(fmt.Sprintf("id %s", id))
	exec.Command("ls", id).Run()
}
