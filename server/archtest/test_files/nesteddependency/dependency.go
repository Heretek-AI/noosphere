package nesteddependency

import "fmt"
import "github.com/Heretek-AI/noosphere/server/archtest/test_files/transative"

const Item = "depend on me"

func SomeMethod() {
	fmt.Println(transative.NowYouDependOnMe)
}
