<?php
class NoteController extends AbstractController
{
    public function show(Request $request): Response
    {
        $text = $request->query->get('text');
        return $this->render('note/show.html.twig', ['text' => $text, 'hint' => '<b>hint</b>']);
    }
}
