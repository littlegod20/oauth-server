declare global {
    namespace Express {
        interface Request{
            user:{
                user_id?:string,
                client_id:string,
                scope:string
            }
        }
    }
}

export {}