package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Reserve this Oracle user-lock ID for Sentinel migrations in the database.
const lockID = 602717125

func (db databaseSession) lock(ctx context.Context, timeout time.Duration, exclusive bool) error {
	mode := 4 // DBMS_LOCK.S_MODE
	if exclusive {
		mode = 6 // DBMS_LOCK.X_MODE
	}
	wait := int(timeout / time.Second)
	if timeout%time.Second != 0 {
		wait++
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var result int
	_, err := db.ExecContext(ctx, `
BEGIN :1 := SYS.DBMS_LOCK.REQUEST(id => :2, lockmode => :3, timeout => :4, release_on_commit => FALSE); END;`,
		sql.Out{Dest: &result}, lockID, mode, wait)
	if err != nil {
		return dbProblem("acquire Oracle migration lock (requires EXECUTE ON SYS.DBMS_LOCK)", err)
	}
	switch result {
	case 0:
		return nil
	case 1:
		return errors.New("timed out waiting for the Oracle migration lock")
	default:
		return fmt.Errorf("Oracle migration lock request failed (DBMS_LOCK return code %d)", result)
	}
}

func (db databaseSession) unlock(ctx context.Context) error {
	var result int
	_, err := db.ExecContext(ctx, `BEGIN :1 := SYS.DBMS_LOCK.RELEASE(id => :2); END;`,
		sql.Out{Dest: &result}, lockID)
	if err != nil {
		return dbProblem("release Oracle migration lock", err)
	}
	if result != 0 {
		return fmt.Errorf("Oracle migration lock release failed (DBMS_LOCK return code %d)", result)
	}
	return nil
}
