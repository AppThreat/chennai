<?php
class PostController extends Controller
{
    public function preview(Request $request)
    {
        $body = $request->input('body');
        return view('posts.preview', ['body' => $body, 'note' => '<i>draft</i>']);
    }
}
