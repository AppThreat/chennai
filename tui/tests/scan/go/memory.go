package main

import "unsafe"

func peek(body []byte, offset uintptr) byte {
	at := uintptr(unsafe.Pointer(&body[0]))
	at += offset
	return *(*byte)(unsafe.Pointer(at)) // scan: GOLEM-MS-PTR-001
}

func at(body []byte, index int) byte {
	return body[index]
}
