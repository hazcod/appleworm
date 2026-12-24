package main

import (
	"reflect"
	"testing"
)

func TestAppleCVEInventoryTwinTargets(t *testing.T) {
	inv := &appleCVEHostInventory{DSC: []string{
		"/System/Library/Frameworks/ARKit.framework/Versions/A/ARKit",
		"/System/iOSSupport/System/Library/Frameworks/ARKit.framework/Versions/A/ARKit",
		"/System/Library/SubFrameworks/ARKitCore.framework/Versions/A/ARKitCore",
	}}
	got := appleCVEInventoryTargets(inv, "ARKit", "")
	want := []string{
		"/System/Library/Frameworks/ARKit.framework/Versions/A/ARKit",
		"/System/iOSSupport/System/Library/Frameworks/ARKit.framework/Versions/A/ARKit",
		"/System/Library/SubFrameworks/ARKitCore.framework/Versions/A/ARKitCore",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestAppleCVEInventoryTwinTargetsStillAmbiguousWhenUnrelated(t *testing.T) {
	inv := &appleCVEHostInventory{DSC: []string{
		"/System/Library/Frameworks/Foo.framework/Versions/A/Foo",
		"/System/Library/PrivateFrameworks/Foo.framework/Versions/A/Foo",
	}}
	if got := appleCVEInventoryTargets(inv, "Foo", ""); got != nil {
		t.Fatalf("unrelated ambiguity must stay nil, got %v", got)
	}
}
