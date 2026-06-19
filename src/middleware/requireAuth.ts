import { NextFunction, Request, Response } from "express";
import jwt from 'jsonwebtoken'
import { findTokenByAcess } from "../services/auth.service";
import { JwtPayload } from "../types";

export const requireAuth = async (req:Request, res:Response, next:NextFunction) =>{
    const token = req.headers.authorization

    if(!token || !token.startsWith('Bearer ')){
        return res.status(401).json({message:"Invalid or missing token"})
    }

    const parsed_token = token.split(' ')[1]

    let payload
    try {
        // verify token
        payload = jwt.verify(parsed_token, process.env.JWT_SECRET!)
    } catch (error) {
        return res.status(401).json({message:"Token Expired"})
    }
    
    // fetch token from db
    const tkn = await findTokenByAcess(parsed_token)

    if(!tkn){
        return res.status(404).json({message:'token not found'})
    }

    // check if token has been revoked
    if(tkn.is_revoked){
        return res.status(401).json({message:'token has been rovoked'})
    }

    req.user = payload as JwtPayload
    
    next()
}