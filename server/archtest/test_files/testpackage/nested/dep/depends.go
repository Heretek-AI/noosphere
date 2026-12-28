package dep

import (
	"fmt"

	"github.com/Heretek-AI/noosphere/server/archtest/test_files/nesteddependency"
)

func init() {
	fmt.Println(nesteddependency.Item)
}
