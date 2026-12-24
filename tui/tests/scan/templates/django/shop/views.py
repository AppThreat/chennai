from django.shortcuts import render
from django.utils.html import format_html


def greet(request, name):
    context = {"name": name, "fixed": "<em>hello</em>"}
    context["note"] = request.GET.get("note")
    context["link"] = format_html("<a href='{}'>x</a>", request.GET.get("to"))
    return render(request, "shop/greet.html", context)
