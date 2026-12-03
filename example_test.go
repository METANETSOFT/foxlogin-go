package foxlogin_test

import (
	"fmt"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

func ExampleIsValidEmail() {
	fmt.Println(foxlogin.IsValidEmail("ayse@anka.com.tr"))
	fmt.Println(foxlogin.IsValidEmail("ayse@anka"))
	// Output:
	// true
	// false
}

func ExampleNormalizePhone() {
	fmt.Println(foxlogin.NormalizePhone("+90 (532) 123-45-67"))
	fmt.Println(foxlogin.NormalizePhone("0532 123 45 67"))
	// Output:
	// +905321234567 true
	//  false
}

func ExampleIsValidPhone() {
	fmt.Println(foxlogin.IsValidPhone("+1 415 555 2671"))
	fmt.Println(foxlogin.IsValidPhone("05321234567"))
	// Output:
	// true
	// false
}

func ExampleIsValidUsername() {
	fmt.Println(foxlogin.IsValidUsername("ece_k"))
	fmt.Println(foxlogin.IsValidUsername("ec"))
	// Output:
	// true
	// false
}
