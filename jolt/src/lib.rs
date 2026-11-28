use std::{any::Any, borrow::Cow, collections::HashMap};

pub struct Props(Vec<(Cow<'static, str>, Box<dyn Any>)>);

pub struct Node {
    properties: Props,
    children: Vec<Node>,
}

pub struct Context;

pub trait Component {
    fn render(&self, ctx: Context) -> Node;
}

impl<'a> Component for &'a str
{
    fn render(&self, ctx: Context) -> Node {
        todo!()
    }
}

impl<T> Component for T where T: Fn(Props, Context) -> Node {
    fn render(&self, props: Props, ctx: Context) -> Node {
        self(props, ctx)
    }
}

struct Div<'a, I>(&'a [I])
where
    I: Component;

impl<'a,T> Component for Div<'a,T> where T: Component {
    fn render(&self, props: Props, ctx: Context) -> Node {
        for child in self.0 {
            child.render
        }
        todo!()
    }
}

