//go:build darwin || freebsd || linux || openbsd

package aghos

import (
	"os/user"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGroupID(t *testing.T) {
	t.Parallel()

	t.Run("numeric", func(t *testing.T) {
		t.Parallel()

		gid, err := groupID("9000")
		require.NoError(t, err)
		assert.Equal(t, 9000, gid)
	})

	t.Run("zero", func(t *testing.T) {
		t.Parallel()

		gid, err := groupID("0")
		require.NoError(t, err)
		assert.Equal(t, 0, gid)
	})

	t.Run("negative", func(t *testing.T) {
		t.Parallel()

		_, err := groupID("-3")
		require.Error(t, err)
	})

	t.Run("name", func(t *testing.T) {
		t.Parallel()

		// The current process always has a group, so its name must resolve to
		// the same ID the lookup returns.
		group, err := user.LookupGroupId("0")
		if err != nil {
			t.Skip("no group 0 on this system")
		}

		gid, err := groupID(group.Name)
		require.NoError(t, err)

		expected, err := groupID(group.Gid)
		require.NoError(t, err)
		assert.Equal(t, expected, gid)
	})

	t.Run("unknown_name", func(t *testing.T) {
		t.Parallel()

		_, err := groupID("definitely-not-a-group-name")
		require.Error(t, err)
	})
}
